#!/usr/bin/env bash
# `just release-watch` (ADR 0021): a read-only check that the published releases are still what was
# signed. It changes nothing on GitHub, in a registry or in your repository. It runs every check it
# can, prints one line per check and exits:
#   0  every check passed
#   1  at least one PROBLEM (something is not as it was signed): investigate
#   2  at least one check could not run (network, missing tool, API limit) and there is no PROBLEM;
#      a check that could not run is never reported as ok
#   3  only with --defer-if-release-running: a release run is publishing right now, nothing was checked
#
#   release-watch.sh [--version X.Y.Z[-rc.N]] [--defer-if-release-running]
#
# What it checks (the details are in docs/release.md, "How releases are watched"):
#   a  tags and releases match each other; version format, pre-release flag, immutable
#   b  each tag is annotated, signed by a key in .github/allowed_signers of THIS checkout (run it on
#      main, never the tag's own copy of that file), and its commit is on main
#   c  SHA256SUMS: signature (exact identity), run.sh and every other asset against it and against
#      the digests GitHub reports; the image digest is read from run.sh, never by running it
#   d  the signing run: release.yml, push, the tag's commit, success, approved for `release`
#   e  Docker Hub and GHCR tags: exactly the tags a release set makes, each at the right digest
#   f  cosign verify of the image in both registries, with the constraints run.sh uses
# --version limits c, d and f to one release; a, b and e still look at every tag, but e compares
# digests only for that release.
#
# Everything from the network is untrusted: names and digests are matched against strict patterns
# before use, nothing is evaluated, and anything printed has control characters removed. Needs: bash,
# gh (read access to this repository), cosign 3, curl, jq, git, ssh-keygen, openssl, sha256sum or shasum.
# Env: GITHUB_REPOSITORY (default bahadirsahin/seraf), GH_TOKEN (for gh).
set -euo pipefail

rw_here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$rw_here/release-lib.sh"

RW_IMAGE='bahadirsahin/serafd'
RW_ISSUER='https://token.actions.githubusercontent.com'
RW_MAX_BYTES=5242880
RW_MAX_TAG_PAGES=50
# One jq program makes both kinds of row; the first field is the row type and is matched exactly.
# shellcheck disable=SC2016 # $r is a jq variable
RW_RELEASES_JQ='.[] | . as $r | (["REL", $r.tag_name, ($r.draft | tostring), ($r.prerelease | tostring), ($r.immutable | tostring)] | @tsv), ($r.assets[]? | ["AST", $r.tag_name, .name, (.digest // "")] | @tsv)'
RW_ACCEPT='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'

RW_OK=0
RW_PROBLEMS=0
RW_UNCHECKED=0
RW_TMP=""
RW_REPO=""
RW_PARTIAL=0
RW_ONLY=""
RW_RUNNING_TAG=""
# GitHub keeps workflow runs for at most 90 days in a public repository (from 2026-10-01); a little margin.
RW_RETENTION_DAYS=85
RW_DEFER_HOURS=3

# ---------------------------------------------------------------------------------------------
# Pure helpers (tested offline in release-selftest.sh)
# ---------------------------------------------------------------------------------------------

# rw_clean TEXT: printable ASCII only, no backticks, angle brackets, pipes or backslashes, at most 300
# bytes, and both GitHub workflow-command forms are broken up ("::" becomes ": :", "##[" becomes "## [").
# Anything that came from the network goes through this before it is printed. Every printed line also
# starts with a fixed word, so no line can start with a workflow command, and no markup or terminal
# escape gets through.
rw_clean() {
    printf '%s' "$1" | LC_ALL=C tr -c ' -~' '?' | LC_ALL=C tr -d '\140<>|\134' \
        | LC_ALL=C sed -e ':a' -e 's/::/: :/' -e 'ta' -e 's/##\[/## [/g' | LC_ALL=C cut -c1-300
}

# rw_classify_tag NAME: patch (X.Y.Z), rc (X.Y.Z-rc.N), minor (X.Y), fallback (sha256-<64 hex>) or other.
rw_classify_tag() {
    local re_minor='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' re_fallback='^sha256-[0-9a-f]{64}$'
    if is_release_version "$1"; then
        case "$1" in *-rc.*) echo rc ;; *) echo patch ;; esac
    elif [[ "$1" =~ $re_minor ]]; then
        echo minor
    elif [[ "$1" =~ $re_fallback ]]; then
        echo fallback
    else
        echo other
    fi
}

# rw_expected_tags: stdin "VERSION DIGEST" lines (DIGEST is "-" if unknown); stdout "TAG DIGEST" lines
# for every tag a registry must have: each version, and X.Y for each minor that has a final release,
# pointing at the NEWEST final X.Y.* (numeric order, so 0.10 is newer than 0.9).
rw_expected_tags() {
    awk '
        { print $1, $2 }
        $1 !~ /-/ {
            split($1, p, ".")
            key = p[1] "." p[2]
            if (!(key in patch) || (p[3] + 0) > patch[key]) { patch[key] = p[3] + 0; digest[key] = $2 }
        }
        END { for (key in digest) print key, digest[key] }
    ' | LC_ALL=C sort
}

# rw_runsh_value FILE NAME: the value of the one line `readonly NAME='...'` in run.sh, found by
# parsing the text. run.sh is never executed or sourced. Fails unless there is exactly one such line.
rw_runsh_value() {
    local out count
    [[ "$2" =~ ^[A-Z][A-Z0-9_]*$ ]] || return 1
    out="$(sed -n "s/^readonly $2='\\([^']*\\)'\$/\\1/p" "$1")"
    count="$(printf '%s\n' "$out" | grep -c . || true)"
    [ "$count" = 1 ] || return 1
    printf '%s\n' "$out"
}

# rw_sums_valid FILE: SHA256SUMS in the exact form `sha256sum` writes it, safe file names, no repeats.
rw_sums_valid() {
    local line seen="" re='^[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._-]*$' n=0
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || return 1
        case "$seen" in *"|${line:66}|"*) return 1 ;; esac
        seen="$seen|${line:66}|"
        n=$((n + 1))
    done <"$1"
    [ "$n" -gt 0 ]
}

rw_sha256() { # FILE: the hex digest
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# rw_bundle_cert BUNDLE: the base64 of the signing certificate in a Sigstore bundle, only if the bundle
# has exactly the form the release job writes (one JSON document, no value given twice, the keys below and no
# others, the certificate as plain base64). Every reading of the certificate goes through this one
# function, so all of them read the certificate that was verified.
RW_BUNDLE_JQ='if length == 1 and (.[0] | type == "object" and ((keys - ["mediaType","messageSignature","verificationMaterial"]) == [])
  and (.verificationMaterial | type == "object" and ((keys - ["certificate","timestampVerificationData","tlogEntries"]) == [])
  and (.certificate | type == "object" and keys == ["rawBytes"] and (.rawBytes | type == "string" and test("\\A[A-Za-z0-9+/]+={0,2}\\z")))))
then .[0].verificationMaterial.certificate.rawBytes else error("form") end'
rw_bundle_cert() {
    # No value may be given twice.
    jq -ne --stream '[inputs | select(length == 2) | .[0]] | length == (unique | length)' "$1" >/dev/null || return 1
    jq -s -e -r "$RW_BUNDLE_JQ" "$1"
}

# rw_cert_run_uri BUNDLE: the run invocation URI (extension 1.3.6.1.4.1.57264.1.21) of the signing
# certificate in a Sigstore bundle, only if it has exactly the form of a GitHub Actions run URL.
rw_cert_run_uri() {
    local re='^https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/actions/runs/[0-9]+/attempts/[0-9]+$' uri count
    rw_bundle_cert "$1" \
        | openssl base64 -d -A \
        | openssl x509 -inform DER -noout -text \
        | awk '/1\.3\.6\.1\.4\.1\.57264\.1\.21:/ { getline; print }' \
        | sed -n 's#.*\(https://github\.com/[A-Za-z0-9._-]*/[A-Za-z0-9._-]*/actions/runs/[0-9]*/attempts/[0-9]*\).*#\1#p' >"$RW_TMP/uri.txt" || return 1
    count="$(grep -c . "$RW_TMP/uri.txt" || true)"
    [ "$count" = 1 ] || return 1
    uri="$(cat "$RW_TMP/uri.txt")"
    [[ "$uri" =~ $re ]] || return 1
    printf '%s\n' "$uri"
}

# rw_cert_environment BUNDLE: whether the signing certificate of a Sigstore bundle names the GitHub
# environment `release` (extension 1.3.6.1.4.1.57264.1.23). One more check that the signature came from
# the release job. The value is read exactly from the DER (the UTF8String `release`, bytes 0C 07 ...),
# not from the text output of `openssl x509`. rc 0: exactly one such extension and it names `release`.
# rc 1: it is missing, repeated, or names anything else (the reason is printed: missing, repeated, other).
# rc 2: the certificate cannot be read, or the bundle does not have the exact form the release job writes.
rw_cert_environment() {
    local want='0C0772656C65617365' found
    rw_bundle_cert "$1" 2>/dev/null \
        | openssl base64 -d -A \
        | openssl asn1parse -inform DER >"$RW_TMP/asn1.txt" 2>/dev/null || return 2
    [ -s "$RW_TMP/asn1.txt" ] || return 2
    # Every line must be a normal element line, and each must start exactly where the one before it ends
    # (a header only for a constructed element, header and content for the rest). Text that spills over
    # into extra lines cannot pass this. One output line per extension with this OID: the hex of its
    # value, or `?` if the next line is not an octet string.
    awk '
        BEGIN { next_off = 0 }
        {
            if (!match($0, /^ *[0-9]+:d= *[0-9]+ +hl= *[0-9]+ +l= *[0-9]+ (prim|cons): /)) bad = 1
            else {
                head = substr($0, 1, RLENGTH)
                n = split(head, p, /[^0-9]+/)    # "", offset, depth, header length, length
                off = p[2] + 0; hl = p[4] + 0; len = p[5] + 0
                if (off != next_off || hl < 2) bad = 1
                next_off = (head ~ /cons: $/) ? off + hl : off + hl + len
            }
        }
        /prim: OBJECT +:1\.3\.6\.1\.4\.1\.57264\.1\.23$/ { want = 1; next }
        want && /prim: BOOLEAN/ { next }
        want {
            want = 0
            if (match($0, /prim: OCTET STRING +\[HEX DUMP\]:[0-9A-Fa-f]+$/)) {
                v = $0; sub(/.*\[HEX DUMP\]:/, "", v); print toupper(v)
            } else print "?"
        }
        END { if (bad) exit 3 }
    ' "$RW_TMP/asn1.txt" >"$RW_TMP/env.txt" || return 2
    case "$(grep -c . "$RW_TMP/env.txt" || true)" in
        0) echo missing; return 1 ;;
        1) ;;
        *) echo repeated; return 1 ;;
    esac
    found="$(cat "$RW_TMP/env.txt")"
    if [ "$found" = "$want" ]; then return 0; fi
    echo other
    return 1
}

# rw_epoch Y M D h m s: seconds since 1970-01-01 UTC (no date(1) options differ between systems).
rw_epoch() {
    awk -v y="$1" -v m="$2" -v d="$3" -v h="$4" -v mi="$5" -v s="$6" 'BEGIN {
        y = y + 0; m = m + 0; d = d + 0
        if (m <= 2) y--
        era = int(y / 400)
        yoe = y - era * 400
        mp = (m > 2) ? m - 3 : m + 9
        doy = int((153 * mp + 2) / 5) + d - 1
        doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
        printf "%.0f\n", (era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + s
    }'
}

# rw_iso_epoch 2026-12-19T12:00:00Z
rw_iso_epoch() {
    local re='^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$'
    [[ "$1" =~ $re ]] || return 1
    rw_epoch "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}" "${BASH_REMATCH[6]}"
}

# rw_openssl_epoch "Dec 19 12:00:00 2026 GMT": the date format of `openssl x509 -startdate`.
rw_openssl_epoch() {
    local re='^([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4}) GMT$' mon
    [[ "$1" =~ $re ]] || return 1
    case "${BASH_REMATCH[1]}" in
        Jan) mon=1 ;; Feb) mon=2 ;; Mar) mon=3 ;; Apr) mon=4 ;; May) mon=5 ;; Jun) mon=6 ;;
        Jul) mon=7 ;; Aug) mon=8 ;; Sep) mon=9 ;; Oct) mon=10 ;; Nov) mon=11 ;; Dec) mon=12 ;;
        *) return 1 ;;
    esac
    rw_epoch "${BASH_REMATCH[6]}" "$mon" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}"
}

# rw_cert_not_before BUNDLE: when the signing certificate became valid (seconds since 1970). The
# certificate lives for minutes, so this is the time of the signing run.
rw_cert_not_before() {
    local line
    line="$(rw_bundle_cert "$1" \
        | openssl base64 -d -A \
        | openssl x509 -inform DER -noout -startdate | sed -n 's/^notBefore=//p')" || return 1
    rw_openssl_epoch "$line"
}

# rw_run_age CERT_EPOCH NOW: "old" if GitHub may already have deleted the signing run, else "recent".
rw_run_age() {
    if [ $(($2 - $1)) -gt $((RW_RETENTION_DAYS * 86400)) ]; then echo old; else echo recent; fi
}

# rw_approved FILE: 0 if the approvals answer is an array with an approved entry for the `release`
# environment, 1 if it is anything else that parses (empty, null, an object, no approval), 2 if it is
# not JSON at all.
rw_approved() {
    local rc=0
    jq -e 'type == "array" and any(.[]; type == "object" and .state == "approved" and ((.environments // []) | type == "array" and any(.[]; type == "object" and .name == "release")))' "$1" >/dev/null 2>&1 || rc=$?
    case "$rc" in 0) return 0 ;; 1) return 1 ;; *) return 2 ;; esac
}

# rw_cosign_verdict ERRFILE: "problem" or "unreachable". cosign's message can hold names an attacker
# chose, so quoted and bracketed text is dropped first. The clear verification failures win; the
# network words must stand alone as words; anything else is a problem.
rw_cosign_verdict() {
    local text b='(^|[^A-Za-z0-9_-])' e='([^A-Za-z0-9_-]|$)'
    # shellcheck disable=SC2016 # the backquote is a literal character to delete
    text="$(sed -e 's/"[^"]*"//g' -e "s/'[^']*'//g" -e 's/`[^`]*`//g' -e 's/\[[^]]*\]//g' "$1")"
    if grep -Eiq "${b}(no signatures found|no matching signatures|no matching attestations|expected SAN value)${e}" <<<"$text"; then echo problem; return 0; fi
    if grep -Eiq "${b}(EOF|429|no such host|dial tcp|i/o timeout|connection refused|connection reset|TLS handshake timeout|deadline exceeded|network is unreachable|temporary failure|toomanyrequests|too many requests|rate limit|status code 5[0-9][0-9])${e}" <<<"$text"; then
        echo unreachable
        return 0
    fi
    echo problem
}

# rw_first_error FILE: the first lines of a tool's error output, for the report line (cleaned when printed).
rw_first_error() {
    head -n 2 "$1" | tr '\n' ' ' | cut -c1-160
}

# rw_next_link HDRFILE: the path in the Link header's rel="next", nothing on the last page (no Link
# header at all). A Link header that gives no next path is an answer we cannot read: return 2.
rw_next_link() {
    local n path
    n="$(tr -d '\r' <"$1" | grep -ci '^link:' || true)"
    path="$(tr -d '\r' <"$1" | sed -n 's/^[Ll][Ii][Nn][Kk]: <\([^>]*\)>; *rel="next".*/\1/p' | tail -n 1)"
    if [ -n "$path" ]; then printf '%s\n' "$path"; return 0; fi
    if [ "$n" != 0 ]; then return 2; fi
    return 0
}

# rw_fallback_verdict TAG DIGESTS KNOWN: for a tag sha256-<digest>. "known": the digest is the index of a
# known release. "unknown": a release's files could not be read, so the digest cannot be judged (not
# checked). "skip": a release already has a PROBLEM. "unexpected": nothing explains it.
rw_fallback_verdict() {
    if grep -qxF "sha256:${1#sha256-}" "$2"; then echo known
    elif grep -q ' -$' "$3"; then echo unknown
    elif grep -q ' !$' "$3"; then echo skip
    else echo unexpected; fi
}

# rw_is_bundle_index FILE: an OCI image index whose entries are all Sigstore bundles (what GitHub
# attestations leave under a sha256-<digest> tag). Only the shape is checked, not the signatures.
rw_is_bundle_index() {
    jq -e '.mediaType == "application/vnd.oci.image.index.v1+json" and (.manifests | type == "array" and length > 0 and all(.[]; ((.artifactType // "") | test("^application/vnd\\.dev\\.sigstore\\.bundle(\\.v[0-9.]+\\+json|\\+json;version=[0-9.]+)$"))))' "$1" >/dev/null 2>&1
}

# rw_defer_ok ATTEMPT STARTED_ISO NOW: a running release run only defers the check if it is the first
# attempt and its publish job started less than RW_DEFER_HOURS hours ago.
rw_defer_ok() {
    local started
    [ "$1" = 1 ] || return 1
    started="$(rw_iso_epoch "$2")" || return 1
    [ $(($3 - started)) -lt $((RW_DEFER_HOURS * 3600)) ] && [ $((started - $3)) -lt 300 ]
}

# rw_changelog_versions FILE: the release versions that have a "## [X.Y.Z]" heading ([Unreleased] and
# anything that is not a release version is ignored).
rw_changelog_versions() {
    local v
    sed -n 's/^## \[\([^]]*\)\].*/\1/p' "$1" | while IFS= read -r v; do
        if is_release_version "$v"; then echo "$v"; fi
    done | LC_ALL=C sort -u
}

# rw_tag_ssh_verified BARE TAG SIGNERS: the tag object carries an SSH signature and git accepts it against
# the allowed signers. OpenPGP and X.509 verification is switched off (no program is run for them).
rw_tag_ssh_verified() {
    local obj
    obj="$(git -C "$1" cat-file tag "refs/tags/$2" 2>/dev/null)" || return 1
    grep -q '^-----BEGIN SSH SIGNATURE-----$' <<<"$obj" || return 1
    git -C "$1" -c "gpg.ssh.allowedSignersFile=$3" -c gpg.program=false -c gpg.openpgp.program=false -c gpg.x509.program=false \
        tag -v "$2" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------------------------

rw_ok() { RW_OK=$((RW_OK + 1)); printf 'ok         %s\n' "$(rw_clean "$*")"; }
rw_problem() { RW_PROBLEMS=$((RW_PROBLEMS + 1)); printf 'PROBLEM    %s\n' "$(rw_clean "$*")"; }
rw_unchecked() { RW_UNCHECKED=$((RW_UNCHECKED + 1)); printf 'NOT CHECKED %s\n' "$(rw_clean "$*")"; }
rw_note() { printf 'note       %s\n' "$(rw_clean "$*")"; }

# ---------------------------------------------------------------------------------------------
# Network helpers. rc 0 ok, 1 the server answered with an error (a finding), 2 could not check
# (transport error, timeout, 429, 5xx).
# ---------------------------------------------------------------------------------------------

# rw_get OUTFILE URL [curl args]: https only, no credentials unless the caller passes -K, bounded
# time and size.
rw_get() {
    local out="$1" url="$2" rc=0 code
    shift 2
    case "$url" in https://*) ;; *) return 2 ;; esac
    curl --proto '=https' --tlsv1.2 --proto-redir '=https' --max-redirs 5 --location --fail --silent --show-error \
        --connect-timeout 15 --max-time 120 --max-filesize "$RW_MAX_BYTES" --retry 2 --retry-delay 2 \
        --write-out '%{http_code}' -o "$out" "$@" "$url" >"$RW_TMP/http.code" 2>"$RW_TMP/curl.err" || rc=$?
    [ "$rc" = 0 ] && return 0
    code="$(cat "$RW_TMP/http.code" 2>/dev/null || true)"
    case "$rc:$code" in
        22:429 | 22:5??) return 2 ;;
        22:* | 63:*) return 1 ;;
        *) return 2 ;;
    esac
}

# rw_gh OUTFILE gh-api-args...: 0 ok, 1 HTTP 404, 2 anything else went wrong.
rw_gh() {
    local out="$1" rc=0
    shift
    gh api "$@" >"$out" 2>"$RW_TMP/gh.err" || rc=$?
    [ "$rc" = 0 ] && return 0
    if grep -q 'HTTP 404' "$RW_TMP/gh.err"; then return 1; fi
    return 2
}


# ---------------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------------

# rw_process_tags REFSFILE: one "refs/tags/vX" per line; fills tag-versions.txt, reports odd names.
rw_process_tags() {
    local ref v
    : >"$RW_TMP/tag-versions.txt"
    while IFS= read -r ref; do
        v="${ref#refs/tags/v}"
        if [ "$ref" = "refs/tags/v$v" ] && is_release_version "$v"; then
            echo "$v" >>"$RW_TMP/tag-versions.txt"
        else
            rw_problem "a: tag '$ref' is not vX.Y.Z or vX.Y.Z-rc.N"
        fi
    done <"$1"
}

# rw_process_releases ROWSFILE: rows made by RW_RELEASES_JQ. REL rows carry the release (tag, draft,
# pre-release, immutable), AST rows its assets. The first field is matched exactly, so no tag name can
# hide a release or pass for an asset. Fills rel-versions.txt and assets.tsv.
rw_process_releases() {
    local kind a b c d v want
    : >"$RW_TMP/rel-versions.txt"
    : >"$RW_TMP/assets.tsv"
    while IFS=$'\t' read -r kind a b c d; do
        case "$kind" in
            AST) printf '%s\t%s\t%s\n' "$a" "$b" "$c" >>"$RW_TMP/assets.tsv" ;;
            REL)
                v="${a#v}"
                if [ "$a" != "v$v" ] || ! is_release_version "$v"; then
                    rw_problem "a: release tag '$a' is not vX.Y.Z or vX.Y.Z-rc.N"
                    continue
                fi
                echo "$v" >>"$RW_TMP/rel-versions.txt"
                want=false
                case "$v" in *-rc.*) want=true ;; esac
                if [ "$b" != false ]; then rw_problem "a: release $a is a draft"; fi
                if [ "$c" != "$want" ]; then rw_problem "a: release $a has the wrong pre-release flag ($c, expected $want)"; fi
                case "$d" in
                    true) ;;
                    false) rw_problem "a: release $a is not immutable" ;;
                    *) rw_unchecked "a: GitHub does not report whether release $a is immutable" ;;
                esac
                ;;
            *) rw_problem "a: a row of the release list is not understood" ;;
        esac
    done <"$1"
}

# rw_changelog_missing CHANGELOG VERSIONS: versions with a heading in the changelog but neither a tag nor a release.
rw_changelog_missing() {
    rw_changelog_versions "$1" >"$RW_TMP/changelog-versions.txt"
    LC_ALL=C comm -23 "$RW_TMP/changelog-versions.txt" "$2"
}

# a: tags and releases. Writes $RW_TMP/versions.txt (versions that have a tag or a release).
rw_check_tags_and_releases() {
    local rc=0 before="$RW_PROBLEMS" v cur
    rw_gh "$RW_TMP/refs.txt" --paginate "repos/$RW_REPO/git/matching-refs/tags/v" --jq '.[].ref' || rc=$?
    if [ "$rc" != 0 ]; then rw_unchecked "a: could not list the tags on GitHub"; return 1; fi
    rc=0
    rw_gh "$RW_TMP/releases.tsv" --paginate "repos/$RW_REPO/releases?per_page=100" --jq "$RW_RELEASES_JQ" || rc=$?
    if [ "$rc" != 0 ]; then rw_unchecked "a: could not list the releases on GitHub"; return 1; fi
    rw_process_tags "$RW_TMP/refs.txt"
    rw_process_releases "$RW_TMP/releases.tsv"

    LC_ALL=C sort -u "$RW_TMP/tag-versions.txt" -o "$RW_TMP/tag-versions.txt"
    LC_ALL=C sort -u "$RW_TMP/rel-versions.txt" -o "$RW_TMP/rel-versions.txt"
    if [ ! -s "$RW_TMP/rel-versions.txt" ]; then rw_problem "a: the repository has no published release"; fi
    local only_tag only_rel
    only_tag="$(LC_ALL=C comm -23 "$RW_TMP/tag-versions.txt" "$RW_TMP/rel-versions.txt" | tr '\n' ' ')"
    only_rel="$(LC_ALL=C comm -13 "$RW_TMP/tag-versions.txt" "$RW_TMP/rel-versions.txt" | tr '\n' ' ')"
    if [ -n "$only_tag" ]; then rw_problem "a: tags without a published release: $only_tag"; fi
    if [ -n "$only_rel" ]; then rw_problem "a: releases without a tag: $only_rel"; fi
    LC_ALL=C sort -u "$RW_TMP/tag-versions.txt" "$RW_TMP/rel-versions.txt" >"$RW_TMP/versions.txt"

    # A release deleted everywhere would leave no trace above: the changelog of this checkout is the reference.
    if [ -f CHANGELOG.md ]; then
        cur="$(workspace_version)"
        for v in $(rw_changelog_missing CHANGELOG.md "$RW_TMP/versions.txt"); do
            if [ "$v" = "$cur" ]; then
                rw_note "a: $v is in CHANGELOG.md and Cargo.toml but not tagged yet (a release in preparation)"
            else
                rw_problem "a: CHANGELOG.md has a section for $v but there is no tag and no release"
            fi
        done
    else
        rw_unchecked "a: there is no CHANGELOG.md in this checkout (run this on main)"
    fi
    if [ "$RW_PROBLEMS" = "$before" ]; then
        rw_ok "a: $(grep -c . "$RW_TMP/tag-versions.txt" || true) tags and releases match; pre-release flags, immutability and the changelog checked"
    fi
}

# b: fetch the tags and main into a throwaway bare repository, then check each tag like release-meta.sh
# does (annotated, named, signed by .github/allowed_signers of this checkout, commit on main), plus the
# Cargo.toml version at the tag. Writes $RW_TMP/r/VERSION/commit.
rw_check_signed_tags() {
    local v signers specs="" bare="$RW_TMP/bare" commit cargo
    signers="$PWD/.github/allowed_signers"
    if [ ! -s "$signers" ]; then rw_problem "b: .github/allowed_signers is missing or empty (run this on main)"; return 1; fi
    while IFS= read -r v; do specs="$specs +refs/tags/v$v:refs/tags/v$v"; done <"$RW_TMP/tag-versions.txt"
    git init --bare --quiet "$bare"
    # shellcheck disable=SC2086 # specs is a list of refspecs made from validated versions
    if ! GIT_TERMINAL_PROMPT=0 git -C "$bare" -c protocol.allow=never -c protocol.https.allow=always fetch --no-tags --quiet \
        "https://github.com/$RW_REPO.git" '+refs/heads/main:refs/heads/main' $specs 2>"$RW_TMP/git.err"; then
        rw_unchecked "b: could not fetch the tags and main from GitHub"
        return 1
    fi
    while IFS= read -r v; do
        local tag="v$v" d="$RW_TMP/r/$v" bad=""
        mkdir -p "$d"
        if [ "$(git -C "$bare" cat-file -t "refs/tags/$tag" 2>/dev/null)" != tag ]; then
            rw_problem "b: $tag is a lightweight tag, not an annotated one"
            continue
        fi
        if [ "$(git -C "$bare" cat-file tag "refs/tags/$tag" | sed -n 's/^tag //p;/^$/q')" != "$tag" ]; then bad="$bad the tag object is named differently;"; fi
        if ! rw_tag_ssh_verified "$bare" "$tag" "$signers"; then bad="$bad not SSH-signed by a key in .github/allowed_signers;"; fi
        commit="$(git -C "$bare" rev-parse "refs/tags/$tag^{commit}" 2>/dev/null || true)"
        if ! [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; then bad="$bad no commit;"; fi
        if ! git -C "$bare" merge-base --is-ancestor "$commit" refs/heads/main 2>/dev/null; then bad="$bad commit is not on main;"; fi
        if git -C "$bare" show "$commit:Cargo.toml" >"$d/Cargo.toml" 2>/dev/null; then
            cargo="$(workspace_version "$d/Cargo.toml")"
            if [ "$cargo" != "$v" ]; then bad="$bad Cargo.toml says '$cargo';"; fi
        else
            bad="$bad no Cargo.toml at the tag;"
        fi
        if [ -n "$bad" ]; then
            rw_problem "b: $tag:$bad"
        else
            rw_ok "b: $tag is an annotated tag, SSH-signed by an allowed key, on main, version matches"
        fi
        if [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; then echo "$commit" >"$d/commit"; fi
    done <"$RW_TMP/tag-versions.txt"
}

# c and d for one release. On success writes $RW_TMP/r/VERSION/index (the trusted image index digest).
rw_check_release() {
    local v="$1" tag="v$1" d="$RW_TMP/r/$1" base commit rc uri run_id run_repo
    mkdir -p "$d"
    if [ ! -s "$d/commit" ]; then
        rw_note "c: $tag skipped: its commit is unknown (see the check above)"
        return 0
    fi
    commit="$(cat "$d/commit")"
    base="https://github.com/$RW_REPO/releases/download/$tag"
    local f
    for f in SHA256SUMS SHA256SUMS.sigstore.json run.sh; do
        rc=0
        rw_get "$d/$f" "$base/$f" || rc=$?
        case "$rc" in
            0) ;;
            1) rw_problem "c: $tag: $f cannot be downloaded (the server refused)"; return 0 ;;
            *) rw_unchecked "c: $tag: could not download $f"; return 0 ;;
        esac
    done

    rc=0
    cosign verify-blob "$d/SHA256SUMS" --bundle "$d/SHA256SUMS.sigstore.json" \
        --certificate-identity "https://github.com/$RW_REPO/.github/workflows/release.yml@refs/tags/$tag" \
        --certificate-oidc-issuer "$RW_ISSUER" \
        --certificate-github-workflow-repository "$RW_REPO" \
        --certificate-github-workflow-name Release \
        --certificate-github-workflow-trigger push \
        --certificate-github-workflow-sha "$commit" \
        --certificate-github-workflow-ref "refs/tags/$tag" >/dev/null 2>"$RW_TMP/cosign.err" || rc=$?
    if [ "$rc" != 0 ]; then
        if [ "$(rw_cosign_verdict "$RW_TMP/cosign.err")" = unreachable ]; then
            rw_unchecked "c: $tag: cosign could not reach what it needs to verify SHA256SUMS (cosign said: $(rw_first_error "$RW_TMP/cosign.err"))"
        else
            rw_problem "c: $tag: SHA256SUMS does not verify with the exact release identity (cosign said: $(rw_first_error "$RW_TMP/cosign.err"))"
            : >"$d/untrusted"
        fi
        return 0
    fi

    # One more check that the signature came from the release job: the bundle has exactly the form the
    # release job writes, and its certificate names the `release` environment. A finding is a PROBLEM and
    # the release is not trusted (no `index` below), but the checks that follow still run and show theirs.
    local envwhy envrc=0 envbad=0
    envwhy="$(rw_cert_environment "$d/SHA256SUMS.sigstore.json")" || envrc=$?
    case "$envrc" in
        0) ;;
        1)
            rw_problem "c: $tag: the signing certificate does not name the environment release ($envwhy)"
            envbad=1
            : >"$d/untrusted"
            ;;
        *)
            rw_problem "c: $tag: the signing certificate cannot be read, or the bundle does not have exactly the form the release job writes"
            envbad=1
            : >"$d/untrusted"
            ;;
    esac

    local bad=""
    if ! rw_sums_valid "$d/SHA256SUMS"; then
        rw_problem "c: $tag: SHA256SUMS is not in the expected form"
        return 0
    fi
    local runsh_sha sums_line
    runsh_sha="$(rw_sha256 "$d/run.sh")"
    sums_line="$(awk '$2 == "run.sh" { print $1 }' "$d/SHA256SUMS")"
    if [ "$sums_line" != "$runsh_sha" ]; then bad="$bad run.sh does not match SHA256SUMS;"; fi
    local rv rcommit rdigest
    rv="$(rw_runsh_value "$d/run.sh" RELEASE_VERSION || true)"
    rcommit="$(rw_runsh_value "$d/run.sh" RELEASE_COMMIT || true)"
    rdigest="$(rw_runsh_value "$d/run.sh" IMAGE_DIGEST || true)"
    if [ "$rv" != "$v" ]; then bad="$bad run.sh names another version;"; fi
    if [ "$rcommit" != "$commit" ]; then bad="$bad run.sh names another commit;"; fi
    if ! [[ "$rdigest" =~ ^sha256:[0-9a-f]{64}$ ]]; then bad="$bad run.sh has no valid image digest;"; fi

    # Every asset on the release is in SHA256SUMS (or is SHA256SUMS or its bundle), and the other way round,
    # with the digests GitHub reports.
    local expected="$RW_TMP/expected-assets.txt" actual="$RW_TMP/actual-assets.txt" aname adigest
    {
        awk '{ print $2, "sha256:" $1 }' "$d/SHA256SUMS"
        echo "SHA256SUMS sha256:$(rw_sha256 "$d/SHA256SUMS")"
        echo "SHA256SUMS.sigstore.json sha256:$(rw_sha256 "$d/SHA256SUMS.sigstore.json")"
    } | LC_ALL=C sort -u >"$expected"
    : >"$actual"
    while IFS=$'\t' read -r aname adigest; do
        if [[ "$aname" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] && [[ "$adigest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
            echo "$aname $adigest" >>"$actual"
        else
            bad="$bad an asset has an odd name or no digest ($(rw_clean "$aname"));"
        fi
    done < <(awk -F'\t' -v t="$tag" '$1 == t { print $2 "\t" $3 }' "$RW_TMP/assets.tsv")
    LC_ALL=C sort -u "$actual" -o "$actual"
    local only_sums only_rel
    only_sums="$(LC_ALL=C comm -23 "$expected" "$actual" | cut -d' ' -f1 | head -n 3 | tr '\n' ' ')"
    only_rel="$(LC_ALL=C comm -13 "$expected" "$actual" | cut -d' ' -f1 | head -n 3 | tr '\n' ' ')"
    if [ -n "$only_sums" ]; then bad="$bad listed in SHA256SUMS but missing or different on the release: $only_sums;"; fi
    if [ -n "$only_rel" ]; then bad="$bad on the release but not in SHA256SUMS or with another digest: $only_rel;"; fi

    if [ -n "$bad" ]; then
        rw_problem "c: $tag:$bad"
        : >"$d/untrusted"
    elif [ "$envbad" = 0 ]; then
        rw_ok "c: $tag: SHA256SUMS verifies, run.sh and all $(grep -c . "$actual" || true) assets match it and GitHub's digests"
        echo "$rdigest" >"$d/index"
    fi

    # d: the run named by the certificate.
    rc=0
    uri="$(rw_cert_run_uri "$d/SHA256SUMS.sigstore.json")" || rc=$?
    if [ "$rc" != 0 ]; then
        rw_problem "d: $tag: the certificate has no run invocation URI of the expected form"
        return 0
    fi
    run_repo="$(printf '%s\n' "$uri" | sed -n 's#^https://github\.com/\([^/]*/[^/]*\)/actions/runs/.*#\1#p')"
    run_id="$(printf '%s\n' "$uri" | sed -n 's#.*/actions/runs/\([0-9]*\)/attempts/.*#\1#p')"
    if [ "$run_repo" != "$RW_REPO" ]; then
        rw_problem "d: $tag: the signing run belongs to another repository ($run_repo)"
        return 0
    fi
    local gone=0 dstate=ok now cert_epoch
    rc=0
    rw_gh "$d/run.json" "repos/$RW_REPO/actions/runs/$run_id" || rc=$?
    case "$rc" in
        0) ;;
        1) gone=1 ;;
        *) rw_unchecked "d: $tag: could not read the signing run $run_id"; return 0 ;;
    esac
    bad=""
    if [ "$gone" = 0 ]; then
        local run_path run_event run_sha run_conclusion run_branch
        IFS='|' read -r run_path run_event run_sha run_conclusion run_branch < <(jq -r '[.path, .event, .head_sha, .conclusion, .head_branch] | map(. // "") | join("|")' "$d/run.json")
        [[ "$run_path" =~ ^\.github/workflows/release\.yml(@.*)?$ ]] || bad="$bad not release.yml;"
        [ "$run_event" = push ] || bad="$bad event is not push;"
        [ "$run_sha" = "$commit" ] || bad="$bad built another commit;"
        [ "$run_conclusion" = success ] || bad="$bad did not succeed;"
        [ "$run_branch" = "$tag" ] || bad="$bad ran for another ref;"
        rc=0
        rw_gh "$d/approvals.json" "repos/$RW_REPO/actions/runs/$run_id/approvals" || rc=$?
        case "$rc" in
            0)
                rc=0
                rw_approved "$d/approvals.json" || rc=$?
                case "$rc" in
                    0) ;;
                    1) bad="$bad no approval for the release environment;" ;;
                    *) dstate=unchecked; rw_unchecked "d: $tag: the approvals of run $run_id are not readable" ;;
                esac
                ;;
            1) gone=1 ;;
            *) dstate=unchecked; rw_unchecked "d: $tag: could not read the approvals of run $run_id" ;;
        esac
    fi
    # GitHub deletes workflow runs after the retention period (90 days at most). A missing run or approval
    # is a PROBLEM only for a young release; an old one gets a note, never an "ok".
    if [ "$gone" = 1 ]; then
        now="$(date +%s)"
        if cert_epoch="$(rw_cert_not_before "$d/SHA256SUMS.sigstore.json")"; then
            if [ "$(rw_run_age "$cert_epoch" "$now")" = old ]; then
                dstate=note
                rw_note "d: $tag: GitHub no longer keeps this run; its approval can't be checked again"
            else
                bad="$bad the signing run or its approvals are gone although the release is recent;"
            fi
        else
            dstate=unchecked
            rw_unchecked "d: $tag: the signing run is gone and the certificate date is unreadable"
        fi
    fi
    if [ -n "$bad" ]; then
        rw_problem "d: $tag: signing run $run_id:$bad"
    elif [ "$dstate" = ok ]; then
        rw_ok "d: $tag: signed by release.yml run $run_id (push, the tag's commit, success, approved for release)"
    fi
}

# e: tags of one registry (docker.io or ghcr.io).
rw_registry_setup() { # NAME: sets RW_API_HOST and the token url; writes the auth config
    local name="$1" tokurl tok rc=0
    case "$name" in
        docker.io)
            RW_API_HOST=registry-1.docker.io
            tokurl="https://auth.docker.io/token?service=registry.docker.io&scope=repository:$RW_IMAGE:pull"
            ;;
        ghcr.io)
            RW_API_HOST=ghcr.io
            tokurl="https://ghcr.io/token?scope=repository:$RW_IMAGE:pull"
            ;;
        *) return 2 ;;
    esac
    rw_get "$RW_TMP/token-$name.json" "$tokurl" || rc=$?
    [ "$rc" = 0 ] || return "$rc"
    tok="$(jq -r '.token // .access_token // empty' "$RW_TMP/token-$name.json")"
    [[ "$tok" =~ ^[A-Za-z0-9._~+/=-]+$ ]] || return 1
    printf 'header = "Authorization: Bearer %s"\n' "$tok" >"$RW_TMP/auth-$name.cfg"
}

# rw_registry_tags NAME: all tags (follows the Link header, bounded) into $RW_TMP/tags-NAME.txt.
rw_registry_tags() {
    local name="$1" path="/v2/$RW_IMAGE/tags/list?n=100" page=0 rc=0 re="^/v2/$RW_IMAGE/tags/list\\?[A-Za-z0-9_.=&%-]+\$"
    : >"$RW_TMP/tags-$name.txt"
    while [ -n "$path" ]; do
        page=$((page + 1))
        [ "$page" -le "$RW_MAX_TAG_PAGES" ] || return 1
        rc=0
        rw_get "$RW_TMP/page.json" "https://$RW_API_HOST$path" -K "$RW_TMP/auth-$name.cfg" -D "$RW_TMP/page.hdr" || rc=$?
        [ "$rc" = 0 ] || return "$rc"
        jq -r '.tags[]?' "$RW_TMP/page.json" >>"$RW_TMP/tags-$name.txt" || return 1
        rc=0
        path="$(rw_next_link "$RW_TMP/page.hdr")" || rc=$?
        [ "$rc" = 0 ] || return 2
        if [ -n "$path" ] && ! [[ "$path" =~ $re ]]; then return 1; fi
    done
    LC_ALL=C sort -u "$RW_TMP/tags-$name.txt" -o "$RW_TMP/tags-$name.txt"
}

# rw_tag_digest NAME TAG: the digest the registry reports for the tag (HEAD, which Docker Hub does not count).
rw_tag_digest() {
    local name="$1" tag="$2" rc=0 digest
    rw_get "$RW_TMP/head.hdr" "https://$RW_API_HOST/v2/$RW_IMAGE/manifests/$tag" -I -K "$RW_TMP/auth-$name.cfg" -H "Accept: $RW_ACCEPT" || rc=$?
    [ "$rc" = 0 ] || return "$rc"
    digest="$(tr -d '\r' <"$RW_TMP/head.hdr" | awk 'tolower($1) == "docker-content-digest:" { print $2 }' | tail -n 1)"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$digest"
}

# $RW_TMP/known.txt: "VERSION DIGEST" for the releases whose index digest is trusted; "-" if it could not be
# read, "!" if the release already has a PROBLEM.
rw_check_registry() {
    local name="$1" rc=0 tag t cls dg want unexpected="" missing="" wrong="" badcontent="" unknown=0 skipped=0 total=0 fallbacks=0 verdict
    rw_registry_setup "$name" || rc=$?
    if [ "$rc" != 0 ]; then
        if [ "$rc" = 1 ]; then rw_problem "e: $name: the registry refused an anonymous token"; else rw_unchecked "e: $name: could not get an anonymous token"; fi
        return 0
    fi
    rc=0
    rw_registry_tags "$name" || rc=$?
    if [ "$rc" != 0 ]; then
        if [ "$rc" = 1 ]; then rw_problem "e: $name: the tag list cannot be read (refused, too long or malformed)"; else rw_unchecked "e: $name: could not read the tag list"; fi
        return 0
    fi
    rw_expected_tags <"$RW_TMP/known.txt" >"$RW_TMP/expected-$name.txt"
    while IFS= read -r t; do
        total=$((total + 1))
        cls="$(rw_classify_tag "$t")"
        case "$cls" in
            patch | rc | minor)
                if ! grep -q "^$(printf '%s' "$t" | sed 's/[.]/\\./g') " "$RW_TMP/expected-$name.txt"; then unexpected="$unexpected $t"; fi
                ;;
            fallback)
                # Only GHCR has them (GitHub attestations). Docker Hub has none.
                if [ "$name" != ghcr.io ]; then unexpected="$unexpected $t"; continue; fi
                fallbacks=$((fallbacks + 1))
                verdict=known
                if [ "$RW_PARTIAL" = 0 ]; then verdict="$(rw_fallback_verdict "$t" "$RW_TMP/index-digests.txt" "$RW_TMP/known.txt")"; fi
                case "$verdict" in
                    unexpected) unexpected="$unexpected $t"; continue ;;
                    unknown) unknown=$((unknown + 1)); continue ;;
                    skip) skipped=$((skipped + 1)); continue ;;
                esac
                rc=0
                rw_get "$RW_TMP/fallback.json" "https://$RW_API_HOST/v2/$RW_IMAGE/manifests/$t" -K "$RW_TMP/auth-$name.cfg" -H "Accept: application/vnd.oci.image.index.v1+json" || rc=$?
                if [ "$rc" = 2 ]; then unknown=$((unknown + 1))
                elif [ "$rc" != 0 ] || ! rw_is_bundle_index "$RW_TMP/fallback.json"; then badcontent="$badcontent $t"; fi
                ;;
            *) unexpected="$unexpected $t" ;;
        esac
    done <"$RW_TMP/tags-$name.txt"
    while read -r tag want; do
        if ! grep -qxF "$tag" "$RW_TMP/tags-$name.txt"; then
            missing="$missing $tag"
            continue
        fi
        if [ "$want" = "!" ]; then skipped=$((skipped + 1)); continue; fi
        if [ "$want" = "-" ]; then
            if [ "$RW_PARTIAL" = 0 ]; then unknown=$((unknown + 1)); fi
            continue
        fi
        rc=0
        dg="$(rw_tag_digest "$name" "$tag")" || rc=$?
        if [ "$rc" = 2 ]; then unknown=$((unknown + 1)); continue; fi
        if [ "$rc" != 0 ] || [ "$dg" != "$want" ]; then wrong="$wrong $tag"; fi
    done <"$RW_TMP/expected-$name.txt"
    local bad=0
    if [ -n "$unexpected" ]; then rw_problem "e: $name: tags that no release explains:$unexpected"; bad=1; fi
    if [ -n "$badcontent" ]; then rw_problem "e: $name: attestation tags that are not an index of Sigstore bundles:$badcontent"; bad=1; fi
    if [ -n "$missing" ]; then rw_problem "e: $name: missing tags:$missing"; bad=1; fi
    if [ -n "$wrong" ]; then rw_problem "e: $name: tags at the wrong digest:$wrong"; bad=1; fi
    if [ "$unknown" -gt 0 ]; then rw_unchecked "e: $name: $unknown tags could not be compared (digest unknown or registry unreachable)"; bad=1; fi
    # Never "ok" for a digest that was not compared.
    if [ "$skipped" -gt 0 ]; then rw_note "e: $name: $skipped tags not compared, because a release was reported above"; bad=1; fi
    if [ "$bad" = 0 ]; then
        local extra=""
        if [ "$fallbacks" -gt 0 ]; then extra="; the $fallbacks sha256- tags are checked to be indexes of Sigstore bundles, their content is not verified"; fi
        if [ "$RW_PARTIAL" = 1 ]; then
            rw_ok "e: $name: $total tags, none missing and all named by a release; digests compared only for v$RW_ONLY (--version), not the full set$extra"
        else
            rw_ok "e: $name: $total tags, exactly the expected set, each at its release's digest$extra"
        fi
    fi
}

# f: cosign verify of the image in one registry, with the constraints run.sh uses.
rw_check_image() {
    local v="$1" name="$2" tag="v$1" d="$RW_TMP/r/$1" digest commit rc=0
    if [ -e "$d/untrusted" ]; then
        rw_note "f: $tag $name: skipped, its SHA256SUMS or run.sh was reported above"
        return 0
    fi
    if [ ! -s "$d/index" ] || [ ! -s "$d/commit" ]; then
        rw_unchecked "f: $tag $name: no trusted image digest to verify"
        return 0
    fi
    digest="$(cat "$d/index")"
    commit="$(cat "$d/commit")"
    cosign verify "$name/$RW_IMAGE@$digest" \
        --certificate-identity "https://github.com/$RW_REPO/.github/workflows/release.yml@refs/tags/$tag" \
        --certificate-oidc-issuer "$RW_ISSUER" \
        --certificate-github-workflow-repository "$RW_REPO" \
        --certificate-github-workflow-trigger push \
        --certificate-github-workflow-sha "$commit" \
        --certificate-github-workflow-ref "refs/tags/$tag" >/dev/null 2>"$RW_TMP/cosign.err" || rc=$?
    if [ "$rc" = 0 ]; then
        rw_ok "f: $tag: the image in $name verifies with the exact release identity"
    elif [ "$(rw_cosign_verdict "$RW_TMP/cosign.err")" = unreachable ]; then
        rw_unchecked "f: $tag: cosign could not reach $name or Sigstore (cosign said: $(rw_first_error "$RW_TMP/cosign.err"))"
    else
        rw_problem "f: $tag: the image $digest in $name does not verify with the exact release identity (cosign said: $(rw_first_error "$RW_TMP/cosign.err"))"
    fi
}

# --defer-if-release-running: true if a release.yml run for a tag that verifies is past its approval and
# not finished (the registry tags and the release are then half moved).
rw_release_running() {
    local id branch sha attempt rc=0 bare="$RW_TMP/bare" signers="$PWD/.github/allowed_signers" job status started now
    rw_gh "$RW_TMP/running.tsv" "repos/$RW_REPO/actions/workflows/release.yml/runs?event=push&per_page=20" \
        --jq '.workflow_runs[] | select(.status != "completed") | [.id, (.head_branch // ""), .head_sha, (.run_attempt // 0)] | map(tostring) | join("|")' || rc=$?
    [ "$rc" = 0 ] || return 1
    [ -s "$RW_TMP/running.tsv" ] || return 1
    [ -s "$signers" ] || return 1
    now="$(date +%s)"
    while IFS='|' read -r id branch sha attempt; do
        [[ "$id" =~ ^[0-9]+$ ]] || continue
        [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || continue
        [ "$attempt" = 1 ] || continue
        if [ "$branch" != "v${branch#v}" ] || ! is_release_version "${branch#v}"; then continue; fi
        [ -d "$bare" ] || git init --bare --quiet "$bare"
        GIT_TERMINAL_PROMPT=0 git -C "$bare" -c protocol.allow=never -c protocol.https.allow=always fetch --no-tags --quiet \
            "https://github.com/$RW_REPO.git" "+refs/tags/$branch:refs/tags/$branch" 2>/dev/null || continue
        rw_tag_ssh_verified "$bare" "$branch" "$signers" || continue
        [ "$(git -C "$bare" rev-parse "refs/tags/$branch^{commit}")" = "$sha" ] || continue
        rc=0
        rw_gh "$RW_TMP/jobs.json" "repos/$RW_REPO/actions/runs/$id/jobs" || rc=$?
        [ "$rc" = 0 ] || continue
        job="$(jq -r '[.jobs[] | select(.name == "Publish, sign and attest") | [.status, (.started_at // "")] | join("|")] | first // "none|"' "$RW_TMP/jobs.json")"
        status="${job%%|*}"
        started="${job#*|}"
        case "$status" in
            in_progress | completed)
                if rw_defer_ok "$attempt" "$started" "$now"; then RW_RUNNING_TAG="$branch"; return 0; fi
                ;;
        esac
    done <"$RW_TMP/running.tsv"
    return 1
}

# ---------------------------------------------------------------------------------------------

rw_main() {
    local only="" defer=false tool
    while [ $# -gt 0 ]; do
        case "$1" in
            --version) [ $# -ge 2 ] || { echo "release-watch: --version needs a value" >&2; return 2; }; only="$2"; shift 2 ;;
            --defer-if-release-running) defer=true; shift ;;
            *) echo "usage: release-watch.sh [--version X.Y.Z[-rc.N]] [--defer-if-release-running]" >&2; return 2 ;;
        esac
    done
    RW_ONLY="$only"
    if [ -n "$only" ] && ! is_release_version "$only"; then echo "release-watch: '$(rw_clean "$only")' is not X.Y.Z or X.Y.Z-rc.N" >&2; return 2; fi
    for tool in gh cosign curl jq git ssh-keygen openssl awk sed; do
        command -v "$tool" >/dev/null 2>&1 || { echo "release-watch: '$tool' is not installed; nothing was checked" >&2; return 2; }
    done
    command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || { echo "release-watch: neither sha256sum nor shasum is installed; nothing was checked" >&2; return 2; }
    RW_REPO="${GITHUB_REPOSITORY:-bahadirsahin/seraf}"
    [[ "$RW_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { echo "release-watch: bad repository name" >&2; return 2; }
    cd "$(git rev-parse --show-toplevel)"

    RW_TMP="$(mktemp -d)"
    trap 'rm -rf "$RW_TMP"' EXIT

    if [ "$defer" = true ] && rw_release_running; then
        echo "release-watch: SKIPPED: the release run for $(rw_clean "$RW_RUNNING_TAG") is publishing right now, so tags and registries are half moved. Nothing was checked."
        return 3
    fi

    echo "release-watch: $RW_REPO, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    if ! rw_check_tags_and_releases; then
        echo "release-watch: $RW_OK ok, $RW_PROBLEMS problems, $RW_UNCHECKED not checked"
        [ "$RW_PROBLEMS" = 0 ] || return 1
        return 2
    fi
    if [ -n "$only" ] && ! grep -qxF "$only" "$RW_TMP/versions.txt"; then
        rw_problem "there is no tag or release v$only"
    fi
    rw_check_signed_tags || true

    # c and d (the selected releases), collecting the trusted index digests.
    local v selected="$RW_TMP/selected.txt"
    if [ -n "$only" ]; then echo "$only" >"$selected"; RW_PARTIAL=1; else cp "$RW_TMP/versions.txt" "$selected"; fi
    while IFS= read -r v; do
        if grep -qxF "$v" "$RW_TMP/rel-versions.txt"; then rw_check_release "$v"; fi
    done <"$selected"

    # e: the registries, against every release whose digest is trusted.
    : >"$RW_TMP/known.txt"
    : >"$RW_TMP/index-digests.txt"
    while IFS= read -r v; do
        if [ -s "$RW_TMP/r/$v/index" ]; then
            echo "$v $(cat "$RW_TMP/r/$v/index")" >>"$RW_TMP/known.txt"
            cat "$RW_TMP/r/$v/index" >>"$RW_TMP/index-digests.txt"
        elif [ -e "$RW_TMP/r/$v/untrusted" ]; then
            echo "$v !" >>"$RW_TMP/known.txt"   # already reported as a PROBLEM
        else
            echo "$v -" >>"$RW_TMP/known.txt"
        fi
    done <"$RW_TMP/rel-versions.txt"
    if [ "$RW_PARTIAL" = 1 ]; then rw_note "e: --version $only: digests are compared only for that release; other tags are checked by name"; fi
    rw_check_registry docker.io
    rw_check_registry ghcr.io

    # f: signatures of the images.
    while IFS= read -r v; do
        if grep -qxF "$v" "$RW_TMP/rel-versions.txt"; then
            rw_check_image "$v" docker.io
            rw_check_image "$v" ghcr.io
        fi
    done <"$selected"

    echo "release-watch: $RW_OK ok, $RW_PROBLEMS problems, $RW_UNCHECKED not checked"
    if [ "$RW_PROBLEMS" -gt 0 ]; then return 1; fi
    if [ "$RW_UNCHECKED" -gt 0 ]; then return 2; fi
    return 0
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    rw_main "$@"
fi
