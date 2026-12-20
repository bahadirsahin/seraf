#!/usr/bin/env bash
# Offline self-test of the rendered run.sh (ADR 0021): nothing here talks to a registry or to GitHub.
#   release-selftest.sh FILES_DIR VERSION
#   release-selftest.sh --reproduce      (offline tests of the pure parts of scripts/reproduce.sh)
# FILES_DIR holds run.sh and the archives. A fake `curl` serves them from FILES_DIR. Checks that the
# baked values cannot be overridden by the environment, that bad settings are refused, that a missing
# cosign stops `verify` and `deploy`, that `deploy --ui` validates its input and prepares the host
# (with stubbed sudo, id, stat, ...), that a tampered archive is never installed, and (on Linux
# x86_64) that the real archive installs and starts. It also tests the pure parts of release-watch.sh.
set -euo pipefail

fail() { echo "release-selftest: FAIL: $*" >&2; exit 1; }

# The pure parts of scripts/reproduce.sh: argument parsing, version checks, parsing of run.sh and the
# index, the comparison and the verdict (exit status). No network, no Docker, no build. Runs in a
# subshell, because reproduce.sh defines its own helpers.
# The variables set by the sourced functions (want_version, archs, EXPECTED, ...) are read here.
# shellcheck disable=SC2154,SC2034,SC2016
reproduce_selftest() {
    local here
    here="$(cd "$(dirname "$0")" && pwd)"
    # shellcheck source=/dev/null
    . "$here/reproduce.sh"
    fail() { echo "release-selftest: FAIL (reproduce): $*" >&2; exit 1; }
    work="$(mktemp -d)"   # global on purpose: the EXIT trap runs after this function returns
    trap 'rm -rf "$work"' EXIT
    local h1 h2 d1 d2
    h1="$(printf 'a%.0s' {1..64})"
    h2="$(printf 'b%.0s' {1..64})"
    d1="sha256:$h1"
    d2="sha256:$h2"

    # Arguments.
    ok_args() { parse_args "$@" || fail "refused good arguments: $* ($ARGS_ERROR)"; }
    bad_args() { if parse_args "$@"; then fail "accepted bad arguments: $*"; fi; }
    ok_args 0.3.0
    [ "$want_version" = 0.3.0 ] && [ -z "$want_arch" ] && [ "$want_macos" = 0 ] || fail "defaults wrong"
    ok_args v0.3.0-rc.2 --arch both --with-macos
    [ "$want_version" = 0.3.0-rc.2 ] && [ "$want_arch" = both ] && [ "$want_macos" = 1 ] || fail "options wrong"
    ok_args --arch=arm64 1.20.3
    [ "$want_arch" = arm64 ] || fail "--arch= form"
    bad_args
    bad_args --arch both
    bad_args 0.3
    bad_args 01.2.3
    bad_args 0.3.0-rc.0
    bad_args 0.3.0-beta
    bad_args 'v0.3.0;touch x'
    bad_args '$(id)'
    bad_args 0.3.0 0.3.1
    bad_args 0.3.0 --arch
    bad_args 0.3.0 --arch riscv64
    bad_args 0.3.0 --arch amd64 --arch arm64
    bad_args 0.3.0 --bogus
    bad_args 0.3.0 --with-macos=yes
    want_arch="" resolve_archs arm64 || fail "resolve arm64"
    [ "$archs" = arm64 ] || fail "default arch is not the host's"
    want_arch=both resolve_archs amd64
    [ "$archs" = "amd64 arm64" ] || fail "both"
    want_arch=amd64 resolve_archs arm64
    [ "$archs" = amd64 ] || fail "explicit arch"
    if resolve_archs s390x; then fail "accepted an unsupported host"; fi
    [ "$(arch_triple amd64)" = x86_64-linux ] && [ "$(arch_triple arm64)" = aarch64-linux ] || fail "arch_triple"

    # Comparison and verdict.
    local rc
    check_verdict() { # WANT_RC DESCRIPTION
        rc=0
        verdict || rc=$?
        [ "$rc" = "$1" ] || fail "$2: expected exit $1, got $rc"
    }
    reset() { EXPECTED=""; RESULTS=""; }
    reset; expect_item a; expect_item b
    compare_value a "$h1" "$h1"; compare_value b "$d1" "$d1"
    check_verdict 0 "all match"
    reset; expect_item a; expect_item b
    compare_value a "$h1" "$h1"; compare_value b "$d1" "$d2"
    check_verdict 1 "one mismatch"
    reset; expect_item a; expect_item b
    compare_value a "$h1" "$h1"
    check_verdict 2 "an expected item has no result"
    case "$TABLE" in *"no result"*) ;; *) fail "the table does not show the missing item" ;; esac
    reset; expect_item a
    compare_value a "$h1" ""
    check_verdict 2 "empty rebuilt value"
    reset; expect_item a
    compare_value a "" "$h1"
    check_verdict 2 "empty published value"
    reset; expect_item a
    compare_value a "$h1" "not-a-digest"
    check_verdict 2 "malformed value"
    reset; expect_item a; expect_item b
    compare_value a "$h1" "$h2"; record b ERROR "build failed"
    check_verdict 1 "a mismatch wins over an error"
    reset; expect_item a; expect_item b
    compare_value a "$h1" "$h1"; record b SKIP "on purpose"
    check_verdict 2 "an expected item that was skipped is not a match"
    reset; expect_item a
    compare_value a "$h1" "$h1"; record x SKIP "not compared on purpose"
    check_verdict 0 "skipped extras do not fail"
    case "$TABLE" in *SKIP*) ;; *) fail "SKIP is not shown" ;; esac
    reset; record x SKIP "only skips"
    check_verdict 2 "nothing compared"
    reset; expect_item a
    record a MATCH "$h1"; record a MISMATCH "second result differs"
    check_verdict 1 "two results for one item: the worst counts"
    reset; expect_item a
    compare_value a "$d1" "$h1"
    check_verdict 1 "a digest with and without the prefix is a different value"

    # run.sh is parsed, never run.
    {
        echo '#!/usr/bin/env bash'
        echo "touch '$work/pwned'"
        echo "readonly RELEASE_VERSION='0.3.0'"
        echo "readonly RELEASE_COMMIT='$(printf 'c%.0s' {1..40})'"
        echo "readonly IMAGE_DIGEST='$d1'"
    } >"$work/run.sh"
    [ "$(run_sh_value "$work/run.sh" IMAGE_DIGEST 'sha256:[0-9a-f]{64}')" = "$d1" ] || fail "run.sh digest not read"
    [ "$(run_sh_value "$work/run.sh" RELEASE_VERSION '[0-9.rc-]+')" = 0.3.0 ] || fail "run.sh version not read"
    [ ! -e "$work/pwned" ] || fail "run.sh was executed"
    if run_sh_value "$work/run.sh" IMAGE_DIGEST 'sha256:[0-9a-f]{63}' >/dev/null; then fail "short digest accepted"; fi
    if run_sh_value "$work/run.sh" NO_SUCH_NAME '.*' >/dev/null; then fail "missing name accepted"; fi
    printf "readonly IMAGE_DIGEST='%s'\nreadonly IMAGE_DIGEST='%s'\n" "$d1" "$d2" >"$work/dup.sh"
    if run_sh_value "$work/dup.sh" IMAGE_DIGEST 'sha256:[0-9a-f]{64}' >/dev/null; then fail "a doubled line was accepted"; fi
    printf "readonly IMAGE_DIGEST='%s'; touch x\n" "$d1" >"$work/inj.sh"
    if run_sh_value "$work/inj.sh" IMAGE_DIGEST 'sha256:[0-9a-f]{64}' >/dev/null; then fail "trailing code was accepted"; fi

    # SHA256SUMS lookups.
    printf '%s  run.sh\n%s  other.tar.gz\n%s  other.tar.gz\n' "$h1" "$h1" "$h2" >"$work/SUMS"
    [ "$(sums_hash "$work/SUMS" run.sh)" = "$h1" ] || fail "sums_hash"
    if sums_hash "$work/SUMS" missing >/dev/null; then fail "sums_hash found a missing name"; fi
    if sums_hash "$work/SUMS" other.tar.gz >/dev/null; then fail "sums_hash accepted a name listed twice"; fi
    if sums_hash "$work/SUMS" run >/dev/null; then fail "sums_hash matched a part of a name"; fi

    # The published index.
    local m1 m2
    m1="sha256:$(printf '1%.0s' {1..64})"
    m2="sha256:$(printf '2%.0s' {1..64})"
    printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests": [ {"digest":"%s","size":7,"platform":{"architecture":"amd64","os":"linux"}},{"digest":"%s","size":9,"platform":{"architecture":"arm64","os":"linux"}}]}\n' \
        "$m1" "$m2" >"$work/index.json"
    [ "$(index_manifest_digest "$work/index.json" amd64)" = "$m1" ] || fail "amd64 manifest"
    [ "$(index_manifest_digest "$work/index.json" arm64)" = "$m2" ] || fail "arm64 manifest"
    if index_manifest_digest "$work/index.json" riscv64 >/dev/null; then fail "an absent platform was found"; fi
    sed 's/arm64/amd64/' "$work/index.json" >"$work/index-dup.json"
    if index_manifest_digest "$work/index-dup.json" amd64 >/dev/null; then fail "two amd64 entries were accepted"; fi
    sed 's#image.index.v1+json#image.other#' "$work/index.json" >"$work/index-bad.json"
    if index_manifest_digest "$work/index-bad.json" amd64 >/dev/null; then fail "a wrong media type was accepted"; fi
    echo '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"sha256:xyz","platform":{"architecture":"amd64","os":"linux"}}]}' >"$work/index-short.json"
    if index_manifest_digest "$work/index-short.json" amd64 >/dev/null; then fail "a short digest was accepted"; fi

    # Archive members.
    local pk="$work/pk/seraf-0.3.0-x86_64-linux"
    mkdir -p "$pk"
    : >"$pk/seraf"; : >"$pk/LICENSE"; : >"$pk/README.md"
    tar -czf "$work/good.tar.gz" -C "$work/pk" seraf-0.3.0-x86_64-linux
    member_names_ok "$work/good.tar.gz" seraf-0.3.0-x86_64-linux seraf yes || fail "good members refused"
    if member_names_ok "$work/good.tar.gz" seraf-0.3.0-x86_64-linux seraf no; then fail "an unexpected README.md was accepted"; fi
    : >"$pk/extra"
    tar -czf "$work/extra.tar.gz" -C "$work/pk" seraf-0.3.0-x86_64-linux
    if member_names_ok "$work/extra.tar.gz" seraf-0.3.0-x86_64-linux seraf yes; then fail "an extra member was accepted"; fi
    rm "$pk/extra" "$pk/LICENSE"
    tar -czf "$work/short.tar.gz" -C "$work/pk" seraf-0.3.0-x86_64-linux
    if member_names_ok "$work/short.tar.gz" seraf-0.3.0-x86_64-linux seraf yes; then fail "a missing member was accepted"; fi
    # Member types: a link or a special file never passes, even with an allowed name.
    local mk="$work/mk"
    mkdir -p "$mk/seraf-0.3.0-x86_64-linux"
    local mkd="$mk/seraf-0.3.0-x86_64-linux" nm0=seraf-0.3.0-x86_64-linux
    : >"$mkd/seraf"; : >"$mkd/LICENSE"; : >"$mkd/README.md"
    tar -czf "$work/plain.tar.gz" -C "$mk" "$nm0"
    member_names_ok "$work/plain.tar.gz" "$nm0" seraf yes || fail "plain archive refused"
    rm "$mkd/seraf"; ln -s /etc/passwd "$mkd/seraf"
    tar -czf "$work/symlink.tar.gz" -C "$mk" "$nm0"
    if member_names_ok "$work/symlink.tar.gz" "$nm0" seraf yes; then fail "a symlink member was accepted"; fi
    rm "$mkd/seraf"; : >"$mkd/seraf"
    rm "$mkd/README.md"; ln "$mkd/LICENSE" "$mkd/README.md"
    tar -czf "$work/hardlink.tar.gz" -C "$mk" "$nm0"
    # a hard link has an allowed name: the unpacked tree must be refused
    dl="$work/dl-t" ; mkdir -p "$dl"; cp "$work/hardlink.tar.gz" "$dl/$nm0.tar.gz"
    if unpack_published "$nm0" seraf yes; then fail "a hard link was accepted"; fi
    [ ! -e "$work/pub/$nm0" ] || fail "a refused tree was left behind"
    cp "$work/symlink.tar.gz" "$dl/$nm0.tar.gz"
    if unpack_published "$nm0" seraf yes; then fail "a symlink archive was unpacked"; fi
    cp "$work/plain.tar.gz" "$dl/$nm0.tar.gz"
    unpack_published "$nm0" seraf yes || fail "a plain archive was refused"
    # tree_is_plain on its own: symlink, fifo and hard link inside an unpacked tree
    mkdir -p "$work/tp/a"
    : >"$work/tp/a/f"
    tree_is_plain "$work/tp" || fail "plain tree refused"
    ln -s f "$work/tp/a/l"
    if tree_is_plain "$work/tp"; then fail "tree with a symlink accepted"; fi
    rm "$work/tp/a/l"; mkfifo "$work/tp/a/p"
    if tree_is_plain "$work/tp"; then fail "tree with a fifo accepted"; fi
    rm "$work/tp/a/p"; ln "$work/tp/a/f" "$work/tp/a/h"
    if tree_is_plain "$work/tp"; then fail "tree with a hard link accepted"; fi

    # Full modes, including setuid, setgid and sticky.
    : >"$work/m"
    chmod 0755 "$work/m"; [ "$(file_mode "$work/m")" = 0755 ] || fail "mode 0755 read as $(file_mode "$work/m")"
    chmod 0644 "$work/m"; [ "$(file_mode "$work/m")" = 0644 ] || fail "mode 0644"
    chmod 4755 "$work/m"; [ "$(file_mode "$work/m")" = 4755 ] || fail "setuid not shown: $(file_mode "$work/m")"
    chmod 2755 "$work/m"; [ "$(file_mode "$work/m")" = 2755 ] || fail "setgid not shown"
    chmod 1755 "$work/m"; [ "$(file_mode "$work/m")" = 1755 ] || fail "sticky not shown"

    # Published files must match SHA256SUMS: a bad one is recorded as MISMATCH, so the verdict is 1.
    dl="$work/dl-s"; mkdir -p "$dl"
    sums_file="$work/dl-s/SHA256SUMS"
    printf 'good\n' >"$dl/a.tar.gz"; printf 'bad\n' >"$dl/b.tar.gz"
    printf '%s  a.tar.gz\n%s  b.tar.gz\n' "$(sha256_of "$dl/a.tar.gz")" "$h1" >"$sums_file"
    reset; expect_item "published a.tar.gz"; expect_item "published b.tar.gz"
    record_published a.tar.gz; record_published b.tar.gz
    check_verdict 1 "an archive that does not match SHA256SUMS"
    [ ! -e "$dl/b.tar.gz" ] || fail "an archive that does not match SHA256SUMS was kept"
    reset; expect_item "published c.tar.gz"
    record_published c.tar.gz
    check_verdict 2 "an archive that is not even listed"

    # The canonical index: the published bytes must be exactly what release-index.sh would write.
    canonical_index 0.3.0 "$work/index.json" "$work/idx1" || fail "canonical_index failed on a good index"
    canonical_index 0.3.0 "$work/idx1" "$work/idx2" || fail "canonical_index failed on its own output"
    cmp -s "$work/idx1" "$work/idx2" || fail "canonical_index is not stable"
    if cmp -s "$work/index.json" "$work/idx1"; then fail "a loosely formatted index was taken as canonical"; fi
    jq -c '. + {extra: 1}' "$work/idx1" >"$work/idx-extra.json"
    canonical_index 0.3.0 "$work/idx-extra.json" "$work/idx3" || fail "canonical_index failed with extra fields"
    if cmp -s "$work/idx-extra.json" "$work/idx3"; then fail "an index with an extra field was taken as canonical"; fi
    canonical_index 0.4.0 "$work/idx1" "$work/idx4" || fail "canonical_index with another version"
    if cmp -s "$work/idx1" "$work/idx4"; then fail "the version is not part of the index"; fi
    printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"%s","size":1,"platform":{"architecture":"amd64","os":"linux"}}]}\n' "$m1" >"$work/idx-one.json"
    if canonical_index 0.3.0 "$work/idx-one.json" "$work/idx5" 2>/dev/null; then fail "an index with one platform was accepted"; fi

    # Signed tags: only an SSH signature by an allowed key passes.
    has_ssh_signature $'tag v1\n\nmsg\n-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----' || fail "ssh block not seen"
    if has_ssh_signature $'tag v1\n\nmsg\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----'; then fail "PGP block accepted"; fi
    if has_ssh_signature $'tag v1\n\nmsg\n-----BEGIN SIGNED MESSAGE-----\nabc'; then fail "X.509 block accepted"; fi
    if has_ssh_signature "tag v1 unsigned"; then fail "unsigned tag accepted"; fi
    if command -v ssh-keygen >/dev/null 2>&1; then
        local tr="$work/tagrepo"
        mkdir "$tr"
        ssh-keygen -q -t ed25519 -N '' -C test -f "$work/k1" >/dev/null
        ssh-keygen -q -t ed25519 -N '' -C test -f "$work/k2" >/dev/null
        printf '* %s\n' "$(cut -d' ' -f1,2 "$work/k1.pub")" >"$work/signers"
        (
            cd "$tr"
            git init -q .
            git config user.email t@example.org; git config user.name t
            git config gpg.format ssh; git config commit.gpgsign false
            git commit -q --allow-empty -m one
            git config user.signingkey "$work/k1.pub"; git tag -s -m signed v1
            git config user.signingkey "$work/k2.pub"; git tag -s -m other-key v2
            git tag -a -m unsigned v3
            # a tag object with a PGP block: git would pick gpg for it
            { git cat-file tag v3; printf -- '-----BEGIN PGP SIGNATURE-----\nAAAA\n-----END PGP SIGNATURE-----\n'; } >"$work/pgp.tag"
            pgp_obj="$(git hash-object -t tag -w --literally "$work/pgp.tag")"
            git update-ref refs/tags/v4 "$pgp_obj"
            # A gpg that accepts everything: git would trust the PGP block of v4 if it could run gpg.
            mkdir -p "$work/fakegpg"
            printf '#!/bin/sh\ncat >/dev/null\necho "[GNUPG:] NEWSIG"\necho "[GNUPG:] GOODSIG 0123456789ABCDEF fake"\necho "[GNUPG:] VALIDSIG 0123456789ABCDEF 2026-01-01 1700000000 0 4 0 1 10 00 0123456789ABCDEF"\necho "[GNUPG:] TRUST_ULTIMATE 0 pgp"\nexit 0\n' >"$work/fakegpg/gpg"
            chmod +x "$work/fakegpg/gpg"
            PATH="$work/fakegpg:$PATH" git -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$work/signers" verify-tag refs/tags/v4 >/dev/null 2>&1 \
                || fail "test setup: the stub gpg does not make a PGP tag verify, so the test below proves nothing"
            if PATH="$work/fakegpg:$PATH" verify_ssh_tag refs/tags/v4 "$work/signers" >/dev/null 2>&1; then fail "a tag with a PGP block was accepted"; fi
            verify_ssh_tag refs/tags/v1 "$work/signers" >/dev/null 2>&1 || fail "a good SSH-signed tag was refused"
            if verify_ssh_tag refs/tags/v2 "$work/signers" >/dev/null 2>&1; then fail "a tag signed by an unknown key was accepted"; fi
            if verify_ssh_tag refs/tags/v3 "$work/signers" >/dev/null 2>&1; then fail "an unsigned tag was accepted"; fi
            if verify_ssh_tag refs/tags/v4 "$work/signers" >/dev/null 2>&1; then fail "a tag with a PGP block was accepted"; fi
        ) || exit 1
    else
        echo "release-selftest: ssh-keygen missing; the live tag test was skipped"
    fi

    # Is the commit on main (the private ref)?
    local br="$work/branchrepo"
    mkdir "$br"
    (
        cd "$br"
        git init -q -b main .
        git config user.email t@example.org; git config user.name t; git config commit.gpgsign false
        git commit -q --allow-empty -m a; git tag onmain
        git switch -q -c side; git commit -q --allow-empty -m b; git tag onside
        commit_on_branch onmain main || fail "an ancestor of main was refused"
        if commit_on_branch onside main; then fail "a commit that is not on main was accepted"; fi
    ) || exit 1

    # Only a directory this script made is ever deleted.
    mkdir -p "$work/wd/other/v1.2.3" "$work/wd/mine/v1.2.3" "$work/wd/mine/notv"
    : >"$work/wd/other/v1.2.3/keep"
    : >"$work/wd/mine/v1.2.3/$WORK_MARKER"; : >"$work/wd/mine/v1.2.3/f"
    : >"$work/wd/mine/notv/$WORK_MARKER"
    if safe_remove_workdir "$work/wd/other/v1.2.3"; then fail "a directory without the marker was deleted"; fi
    [ -f "$work/wd/other/v1.2.3/keep" ] || fail "the unmarked directory lost a file"
    if safe_remove_workdir "wd/mine/v1.2.3"; then fail "a relative path was accepted"; fi
    if safe_remove_workdir "$work/wd/mine/notv"; then fail "a directory not named vX was deleted"; fi
    if safe_remove_workdir /; then fail "the root was accepted"; fi
    ln -s "$work/wd/mine/v1.2.3" "$work/wd/mine/v9.9.9"
    if safe_remove_workdir "$work/wd/mine/v9.9.9"; then fail "a symlink was followed"; fi
    safe_remove_workdir "$work/wd/mine/v1.2.3" || fail "a marked work directory was not deleted"
    [ ! -e "$work/wd/mine/v1.2.3" ] || fail "the marked directory is still there"

    # Cleanup removes the worktree and the private refs, and nothing else.
    local cr="$work/cleanrepo"
    mkdir "$cr"
    (
        cd "$cr"
        git init -q -b main .
        git config user.email t@example.org; git config user.name t; git config commit.gpgsign false
        git commit -q --allow-empty -m a
        git worktree add -q --detach "$work/wt-mine" HEAD
        git worktree add -q --detach "$work/wt-other" HEAD
        git update-ref refs/reproduce/tags/v1 HEAD
        git update-ref refs/reproduce/heads/main HEAD
        git update-ref refs/tags/v1 HEAD
        git update-ref refs/heads/keep HEAD
        root="$cr" src="$work/wt-mine" worktree_added=1 private_refs="refs/reproduce/tags/v1 refs/reproduce/heads/main refs/heads/keep"
        cleanup_run
        [ ! -e "$work/wt-mine" ] || fail "the worktree was not removed"
        [ -d "$work/wt-other" ] || fail "another worktree was removed"
        if git rev-parse -q --verify refs/reproduce/tags/v1 >/dev/null; then fail "a private ref was left"; fi
        if git rev-parse -q --verify refs/reproduce/heads/main >/dev/null; then fail "a private ref was left"; fi
        git rev-parse -q --verify refs/tags/v1 >/dev/null || fail "a normal tag was removed"
        git rev-parse -q --verify refs/heads/keep >/dev/null || fail "a ref outside refs/reproduce was removed"
    ) || exit 1

    # The EXIT trap: a run that did not finish always ends in 2, in this bash too.
    local t_rc
    exit_status() { # FINISHED_VALUE COMMANDS...
        local fin="$1"
        shift
        t_rc=0
        bash -c ". '$here/reproduce.sh'; finished=$fin; trap on_exit EXIT; $*" >/dev/null 2>&1 || t_rc=$?
    }
    exit_status 0 'set -u; : "$not_set_anywhere"'; [ "$t_rc" = 2 ] || fail "unbound variable ended in $t_rc, not 2"
    exit_status 0 'exit 0'; [ "$t_rc" = 2 ] || fail "an unfinished exit 0 ended in $t_rc, not 2"
    exit_status 0 'exit 1'; [ "$t_rc" = 2 ] || fail "an unfinished exit 1 ended in $t_rc, not 2"
    exit_status 0 'false'; [ "$t_rc" = 2 ] || fail "set -e stop ended in $t_rc, not 2"
    exit_status 0 'exit 2'; [ "$t_rc" = 2 ] || fail "exit 2 ended in $t_rc"
    exit_status 1 'exit 1'; [ "$t_rc" = 1 ] || fail "a finished mismatch ended in $t_rc, not 1"
    exit_status 1 'exit 0'; [ "$t_rc" = 0 ] || fail "a finished match ended in $t_rc, not 0"

    # image.sh reads SERAF_SOURCE_DIR and SERAF_RELEASE_OUT only in reproduce mode.
    local out_rel out_rep
    out_rel="$(SERAF_SOURCE_DIR=/nonexistent SERAF_IMAGE_PLATFORM=linux/s390x "$here/image.sh" release 2>&1 || true)"
    case "$out_rel" in *"not a source tree"*) fail "release mode read SERAF_SOURCE_DIR" ;; *"linux/amd64 or linux/arm64"*) ;; *) fail "release mode: unexpected output: $out_rel" ;; esac
    out_rep="$(SERAF_SOURCE_DIR=/nonexistent SERAF_IMAGE_PLATFORM=linux/s390x "$here/image.sh" reproduce 2>&1 || true)"
    case "$out_rep" in *"not a source tree"*) ;; *) fail "reproduce mode ignored SERAF_SOURCE_DIR: $out_rep" ;; esac

    echo "release-selftest: reproduce ok"
}

if [ "${1:-}" = --reproduce ]; then
    (reproduce_selftest)
    exit 0
fi
[ $# -eq 2 ] || fail "usage: FILES_DIR VERSION"
files="$(cd "$1" && pwd)"
version="$2"
run="$files/run.sh"
[ -f "$run" ] || fail "no $run"
bash_bin="$(command -v bash)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# release-watch.sh (the daily read-only check): the pure parts, offline. Its functions are sourced; the
# script itself runs nothing when sourced.
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$repo_root/scripts/release-watch.sh"
# shellcheck disable=SC2034 # read by the sourced functions
RW_TMP="$work"
# Control characters, escapes, markup and workflow commands cannot survive printing, and long text is cut.
cleaned="$(rw_clean $'a\x1b[31m`b<c>|d\\e\n::set-output name=x::y\r\xc3\xa9')"
case "$cleaned" in *[![:print:]]* | *'`'* | *'<'* | *'>'* | *'|'* | *\\*) fail "rw_clean left something unsafe: $cleaned" ;; esac
case "$cleaned" in "a?[31mbcde?: :set-output name=x: :y???") ;; *) fail "rw_clean changed the text unexpectedly: $cleaned" ;; esac
# Both workflow-command forms are broken up, however they are stacked.
for hostile in '::error::x' ':::error' '##[error]x' '###[add-mask]x' 'a ::: b ##[group]'; do
    cleaned="$(rw_clean "$hostile")"
    case "$cleaned" in *'::'* | *'##['*) fail "rw_clean left a workflow command in '$hostile': $cleaned" ;; esac
done
[ "${#cleaned}" -le 300 ] || fail "rw_clean too long"
long_text="$(rw_clean "$(printf 'x%.0s' {1..1000})")"
[ "${#long_text}" = 300 ] || fail "rw_clean did not cut long text to 300"
# Tag classification: exactly the forms a release makes, nothing else.
sha_tag="sha256-$(printf 'a%.0s' {1..64})"
for pair in "0.3.0:patch" "10.20.30:patch" "0.3.0-rc.1:rc" "0.3:minor" "10.2:minor" "$sha_tag:fallback" \
    "latest:other" "0:other" "00.1:other" "0.3.0-rc.0:other" "0.3.0-rc:other" "0.3.0.1:other" "v0.3.0:other" "0.3.0-beta.1:other" \
    "sha256-abc:other" "$sha_tag.sig:other" "sha256-$(printf 'A%.0s' {1..64}):other" "0.3-rc.1:other" "":other; do
    got="$(rw_classify_tag "${pair%:*}")"
    [ "$got" = "${pair##*:}" ] || fail "rw_classify_tag '${pair%:*}' is '$got', expected '${pair##*:}'"
done
# Expected tags: every version, and X.Y at the NEWEST final X.Y.Z by number (0.10 after 0.9), never from a
# release candidate, and no X.Y for a minor that has only candidates.
exp="$(printf '%s\n' '0.9.0 d90' '0.9.1 d91' '0.10.0 d100' '0.10.1 d101' '0.10.2-rc.1 dc' '0.11.0-rc.1 dr' '1.0.0 d1' | rw_expected_tags)"
for want in '0.10 d101' '0.9 d91' '1.0 d1' '0.10.2-rc.1 dc' '0.9.0 d90'; do
    grep -qxF "$want" <<<"$exp" || fail "expected tags lack '$want': $exp"
done
if grep -q '^0\.11 ' <<<"$exp"; then fail "X.Y appeared for a minor with only a release candidate"; fi
[ "$(printf '%s\n' "$exp" | grep -c .)" = 10 ] || fail "wrong number of expected tags: $exp"
# run.sh is parsed, never run: a hostile line next to the real ones changes nothing and runs nothing.
hostile="$work/hostile-run.sh"
cat >"$hostile" <<HOSTILE
readonly IMAGE_DIGEST='sha256:$(printf 'a%.0s' {1..64})'
readonly RELEASE_VERSION='1.2.3'
touch "$work/pwned"
HOSTILE
[ "$(rw_runsh_value "$hostile" IMAGE_DIGEST)" = "sha256:$(printf 'a%.0s' {1..64})" ] || fail "rw_runsh_value did not read the digest"
[ "$(rw_runsh_value "$hostile" RELEASE_VERSION)" = 1.2.3 ] || fail "rw_runsh_value did not read the version"
[ ! -e "$work/pwned" ] || fail "rw_runsh_value ran run.sh"
if rw_runsh_value "$hostile" RELEASE_COMMIT >/dev/null; then fail "rw_runsh_value invented a missing value"; fi
if rw_runsh_value "$hostile" 'A;B' >/dev/null; then fail "rw_runsh_value accepted a bad name"; fi
printf "readonly IMAGE_DIGEST='x'\nreadonly IMAGE_DIGEST='y'\n" >"$work/twice-run.sh"
if rw_runsh_value "$work/twice-run.sh" IMAGE_DIGEST >/dev/null; then fail "rw_runsh_value accepted two values"; fi
# The real run.sh agrees with the way release-selftest reads it above.
[ "$(rw_runsh_value "$run" IMAGE_DIGEST)" = "$(sed -n "s/^readonly IMAGE_DIGEST='\(.*\)'$/\1/p" "$run")" ] || fail "rw_runsh_value differs from sed on the real run.sh"
# SHA256SUMS: only the form sha256sum writes, safe names, no repeats.
h="$(printf 'b%.0s' {1..64})"
printf '%s  run.sh\n%s  seraf-1.0.0.tar.gz\n' "$h" "$h" >"$work/sums-ok"
rw_sums_valid "$work/sums-ok" || fail "a good SHA256SUMS was refused"
for bad in "$h run.sh" "$h  ../run.sh" "$h  /etc/passwd" "${h%b}B  run.sh" "${h%b}  run.sh" "$h  run.sh extra" "$h  -rf" ""; do
    printf '%s\n' "$bad" >"$work/sums-bad"
    if rw_sums_valid "$work/sums-bad"; then fail "a bad SHA256SUMS line was accepted: '$bad'"; fi
done
printf '%s  run.sh\n%s  run.sh\n' "$h" "$h" >"$work/sums-bad"
if rw_sums_valid "$work/sums-bad"; then fail "a repeated name in SHA256SUMS was accepted"; fi
: >"$work/sums-bad"
if rw_sums_valid "$work/sums-bad"; then fail "an empty SHA256SUMS was accepted"; fi
# The run URI of the signing certificate: read from extension 1.3.6.1.4.1.57264.1.21 of a test certificate
# in a bundle, and refused if it is not a GitHub Actions run URL.
make_bundle() { # make_bundle OUT URI
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$work/k.pem" -out "$work/c.pem" \
        -subj /CN=selftest -days 1 -addext "1.3.6.1.4.1.57264.1.21=ASN1:UTF8String:$2" >/dev/null 2>&1 || return 1
    jq -n --arg c "$(openssl x509 -in "$work/c.pem" -outform DER | openssl base64 -A)" '{verificationMaterial: {certificate: {rawBytes: $c}}}' >"$1"
}
if make_bundle "$work/bundle-ok.json" 'https://github.com/o/r/actions/runs/123/attempts/2'; then
    [ "$(rw_cert_run_uri "$work/bundle-ok.json")" = 'https://github.com/o/r/actions/runs/123/attempts/2' ] || fail "rw_cert_run_uri did not read the run URI"
    make_bundle "$work/bundle-bad.json" 'https://evil.example/o/r/actions/runs/123/attempts/2' || fail "could not make a bundle"
    if rw_cert_run_uri "$work/bundle-bad.json" >/dev/null; then fail "rw_cert_run_uri accepted a URI on another host"; fi
    make_bundle "$work/bundle-bad.json" 'https://github.com/o/r/actions/runs/12x/attempts/2' || fail "could not make a bundle"
    if rw_cert_run_uri "$work/bundle-bad.json" >/dev/null; then fail "rw_cert_run_uri accepted a non-numeric run id"; fi
else
    echo "release-selftest: note: this openssl cannot add a custom extension; the run URI test was skipped" >&2
fi
# The environment of the signing certificate: extension 1.3.6.1.4.1.57264.1.23 must be exactly the
# UTF8String `release`. rw_cert_environment returns 0 for that, 1 (with a reason) for a missing,
# repeated or other name, 2 if the certificate cannot be read.
env_cnf="$work/env.cnf"
make_env_bundle() { # make_env_bundle OUT EXTENSION_LINES...: a bundle whose certificate has these extensions
    local out="$1" line
    shift
    {
        printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=selftest\n[ext]\nbasicConstraints=critical,CA:false\n'
        for line in "$@"; do printf '%s\n' "$line"; done
    } >"$env_cnf"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$work/k.pem" -out "$work/c.pem" \
        -config "$env_cnf" -days 1 >/dev/null 2>&1 || return 1
    jq -n --arg c "$(openssl x509 -in "$work/c.pem" -outform DER | openssl base64 -A)" '{verificationMaterial: {certificate: {rawBytes: $c}}}' >"$out"
}
env_check() { # env_check BUNDLE: "RC:reason"
    local rc=0 why
    why="$(rw_cert_environment "$1")" || rc=$?
    printf '%s:%s\n' "$rc" "$why"
}
if make_env_bundle "$work/env-ok.json" '1.3.6.1.4.1.57264.1.23=ASN1:UTF8String:release'; then
    [ "$(env_check "$work/env-ok.json")" = "0:" ] || fail "rw_cert_environment refused the environment release: $(env_check "$work/env-ok.json")"
    # Another extension (the run URI) next to it changes nothing.
    make_env_bundle "$work/env-two-ext.json" '1.3.6.1.4.1.57264.1.21=ASN1:UTF8String:https://github.com/o/r/actions/runs/1/attempts/1' \
        '1.3.6.1.4.1.57264.1.23=ASN1:UTF8String:release' || fail "could not make a bundle"
    [ "$(env_check "$work/env-two-ext.json")" = "0:" ] || fail "rw_cert_environment failed with another extension present"
    # The bundle must have exactly the form the release job writes: another layout, extra keys or a second
    # document are refused by every reader of the certificate (rc 2 here, failure for the others).
    jq '{verificationMaterial: {x509CertificateChain: {certificates: [.verificationMaterial.certificate]}}}' "$work/env-ok.json" >"$work/env-form-1.json"
    jq '. + {cert: .verificationMaterial.certificate.rawBytes}' "$work/env-ok.json" >"$work/env-form-2.json"
    jq '.verificationMaterial.certificate.other = 1' "$work/env-ok.json" >"$work/env-form-3.json"
    cat "$work/env-ok.json" "$work/env-ok.json" >"$work/env-form-4.json"
    jq '.verificationMaterial.certificate.rawBytes |= "!" + .' "$work/env-ok.json" >"$work/env-form-5.json"
    jq '.verificationMaterial.other = 1' "$work/env-ok.json" >"$work/env-form-6.json"
    make_env_bundle "$work/env-dup-src.json" '1.3.6.1.4.1.57264.1.23=ASN1:UTF8String:staging' || fail "could not make a bundle"
    printf '{"verificationMaterial":%s,"verificationMaterial":%s}\n' "$(jq -c .verificationMaterial "$work/env-dup-src.json")" "$(jq -c .verificationMaterial "$work/env-ok.json")" >"$work/env-form-7.json"
    for n in 1 2 3 4 5 6 7; do
        [ "$(env_check "$work/env-form-$n.json")" = "2:" ] || fail "rw_cert_environment accepted a bundle of another form ($n): $(env_check "$work/env-form-$n.json")"
        if rw_bundle_cert "$work/env-form-$n.json" >/dev/null 2>&1; then fail "rw_bundle_cert accepted a bundle of another form ($n)"; fi
        if rw_cert_not_before "$work/env-form-$n.json" >/dev/null 2>&1; then fail "rw_cert_not_before accepted a bundle of another form ($n)"; fi
    done
    rw_bundle_cert "$work/env-ok.json" >/dev/null 2>&1 || fail "rw_bundle_cert refused the exact form"
    rw_cert_not_before "$work/env-ok.json" >/dev/null 2>&1 || fail "rw_cert_not_before refused the exact form"
    if make_bundle "$work/bundle-form.json" 'https://github.com/o/r/actions/runs/123/attempts/2'; then
        jq '. + {cert: .verificationMaterial.certificate.rawBytes}' "$work/bundle-form.json" >"$work/bundle-form-extra.json"
        if rw_cert_run_uri "$work/bundle-form-extra.json" >/dev/null 2>&1; then fail "rw_cert_run_uri accepted a bundle of another form"; fi
        jq '{verificationMaterial: {x509CertificateChain: {certificates: [.verificationMaterial.certificate]}}}' "$work/bundle-form.json" >"$work/bundle-form-chain.json"
        if rw_cert_run_uri "$work/bundle-form-chain.json" >/dev/null 2>&1; then fail "rw_cert_run_uri accepted a certificate chain bundle"; fi
    fi
    # Text in a certificate that spills over into extra lines of the parser output, with lines that look
    # like the environment extension, is refused.
    inj_txt="$(printf 'x\n 99:d=5  hl=2 l=  10 prim: OBJECT            :1.3.6.1.4.1.57264.1.23\n 100:d=5  hl=2 l=   9 prim: OCTET STRING      [HEX DUMP]:0C0772656C65617365')"
    inj_hex="$(printf '%s' "$inj_txt" | od -An -tx1 | tr -d ' \n')"
    if make_env_bundle "$work/env-inj.json" "1.3.6.1.4.1.57264.1.4=DER:$inj_hex"; then
        [ "$(env_check "$work/env-inj.json")" = "2:" ] || fail "rw_cert_environment accepted text with forged lines: $(env_check "$work/env-inj.json")"
    else
        fail "could not make a bundle"
    fi
    make_env_bundle "$work/env-none.json" '1.3.6.1.4.1.57264.1.21=ASN1:UTF8String:https://github.com/o/r/actions/runs/1/attempts/1' || fail "could not make a bundle"
    [ "$(env_check "$work/env-none.json")" = "1:missing" ] || fail "rw_cert_environment: a certificate without the extension: $(env_check "$work/env-none.json")"
    # Another name, and names that only contain `release` (or differ in case or by a character).
    for name in staging production pre-release releases Release release2 xrelease; do
        make_env_bundle "$work/env-other.json" "1.3.6.1.4.1.57264.1.23=ASN1:UTF8String:$name" || fail "could not make a bundle"
        [ "$(env_check "$work/env-other.json")" = "1:other" ] || fail "rw_cert_environment accepted the name '$name': $(env_check "$work/env-other.json")"
    done
    # The same text as another string type, or as the bare text without the DER string, is not the value.
    for ext in '1.3.6.1.4.1.57264.1.23=ASN1:IA5STRING:release' '1.3.6.1.4.1.57264.1.23=ASN1:PRINTABLESTRING:release' \
        '1.3.6.1.4.1.57264.1.23=DER:72656C65617365'; do
        make_env_bundle "$work/env-other.json" "$ext" || fail "could not make a bundle"
        [ "$(env_check "$work/env-other.json")" = "1:other" ] || fail "rw_cert_environment accepted '$ext': $(env_check "$work/env-other.json")"
    done
    # A different extension whose number only starts like it is not the environment.
    make_env_bundle "$work/env-near.json" '1.3.6.1.4.1.57264.1.23.1=ASN1:UTF8String:release' '1.3.6.1.4.1.57264.1.2=ASN1:UTF8String:release' || fail "could not make a bundle"
    [ "$(env_check "$work/env-near.json")" = "1:missing" ] || fail "rw_cert_environment took a neighbouring extension: $(env_check "$work/env-near.json")"
    # Twice (even with the right name both times, or the right name once): openssl will not write the same
    # extension twice, so a second one is made by changing the last byte of the number of a neighbour.
    if command -v perl >/dev/null 2>&1; then
        for second in release staging; do
            make_env_bundle "$work/env-twice-src.json" '1.3.6.1.4.1.57264.1.23=ASN1:UTF8String:release' "1.3.6.1.4.1.57264.1.24=ASN1:UTF8String:$second" || fail "could not make a bundle"
            jq -r '.verificationMaterial.certificate.rawBytes' "$work/env-twice-src.json" | openssl base64 -d -A \
                | perl -0777 -pe 's/(\x2b\x06\x01\x04\x01\x83\xbf\x30\x01)\x18/$1\x17/' >"$work/env-twice.der"
            jq -n --arg c "$(openssl base64 -A <"$work/env-twice.der")" '{verificationMaterial: {certificate: {rawBytes: $c}}}' >"$work/env-twice.json"
            [ "$(env_check "$work/env-twice.json")" = "1:repeated" ] || fail "rw_cert_environment accepted the extension twice ($second): $(env_check "$work/env-twice.json")"
        done
    else
        echo "release-selftest: note: no perl; the repeated environment extension test was skipped" >&2
    fi
else
    echo "release-selftest: note: this openssl cannot add a custom extension; the environment tests were skipped" >&2
fi
# Unreadable: not JSON, no certificate, text that is not base64 of a certificate, an empty certificate.
printf 'not json' >"$work/env-bad.json"
[ "$(env_check "$work/env-bad.json")" = "2:" ] || fail "rw_cert_environment on text that is not JSON: $(env_check "$work/env-bad.json")"
printf '{}' >"$work/env-bad.json"
[ "$(env_check "$work/env-bad.json")" = "2:" ] || fail "rw_cert_environment with no certificate: $(env_check "$work/env-bad.json")"
printf '{"verificationMaterial":{"certificate":{"rawBytes":"bm90IGEgY2VydGlmaWNhdGU="}}}' >"$work/env-bad.json"
[ "$(env_check "$work/env-bad.json")" = "2:" ] || fail "rw_cert_environment on bytes that are not a certificate: $(env_check "$work/env-bad.json")"
printf '{"verificationMaterial":{"certificate":{"rawBytes":""}}}' >"$work/env-bad.json"
[ "$(env_check "$work/env-bad.json")" = "2:" ] || fail "rw_cert_environment on an empty certificate: $(env_check "$work/env-bad.json")"
[ "$(env_check "$work/no-such-bundle.json")" = "2:" ] || fail "rw_cert_environment on a missing file"

# Section c of one release, with a stand-in for cosign that always succeeds and fixed downloads: a bundle
# that is not in the exact form, or whose certificate does not name the environment `release`, is a PROBLEM
# (never NOT CHECKED), the release is not trusted (`untrusted`, no `index`), and the checks after it still run.
rw_flow() { # rw_flow BUNDLE [EXTRA_SUMS_LINE]: prints the output of rw_check_release 1.2.3, then the files it left
    local fx="$work/flow-fixture" out
    rm -rf "$work/flow" "$fx"
    mkdir -p "$work/flow" "$fx"
    printf "readonly RELEASE_VERSION='1.2.3'\nreadonly RELEASE_COMMIT='%s'\nreadonly IMAGE_DIGEST='sha256:%s'\n" "$(printf 'c%.0s' {1..40})" "$(printf 'd%.0s' {1..64})" >"$fx/run.sh"
    printf '%s  run.sh\n' "$(rw_sha256 "$fx/run.sh")" >"$fx/SHA256SUMS"
    if [ -n "${2:-}" ]; then printf '%s\n' "$2" >>"$fx/SHA256SUMS"; fi
    cp "$1" "$fx/SHA256SUMS.sigstore.json"
    : >"$work/assets.tsv"
    for f in run.sh SHA256SUMS SHA256SUMS.sigstore.json; do
        printf 'v1.2.3\t%s\tsha256:%s\n' "$f" "$(rw_sha256 "$fx/$f")" >>"$work/assets.tsv"
    done
    mkdir -p "$work/flow/r/1.2.3"
    printf '%s\n' "$(printf 'c%.0s' {1..40})" >"$work/flow/r/1.2.3/commit"
    local saved_tmp="$RW_TMP" saved_repo="$RW_REPO"
    RW_TMP="$work/flow"
    RW_REPO=o/r
    cp "$work/assets.tsv" "$RW_TMP/assets.tsv"
    out="$(
        # shellcheck disable=SC2329 # called by rw_check_release
        rw_get() { cp "$fx/${1##*/}" "$1"; }
        # shellcheck disable=SC2329
        rw_gh() { return 2; }
        # shellcheck disable=SC2329
        cosign() { return 0; }
        rw_check_release 1.2.3 2>&1 || true
    )"
    RW_TMP="$saved_tmp"
    RW_REPO="$saved_repo"
    printf '%s\n' "$out"
    if [ -e "$work/flow/r/1.2.3/untrusted" ]; then echo "FILE untrusted"; fi
    if [ -s "$work/flow/r/1.2.3/index" ]; then echo "FILE index"; fi
}
if make_env_bundle "$work/flow-good.json" '1.3.6.1.4.1.57264.1.21=ASN1:UTF8String:https://github.com/o/r/actions/runs/1/attempts/1' \
    '1.3.6.1.4.1.57264.1.23=ASN1:UTF8String:release'; then
    flow="$(rw_flow "$work/flow-good.json")"
    case "$flow" in *"PROBLEM"*) fail "section c: a good bundle gave a problem: $flow" ;; esac
    case "$flow" in *"FILE index"*) ;; *) fail "section c: a good bundle left no index: $flow" ;; esac
    case "$flow" in *"FILE untrusted"*) fail "section c: a good bundle was marked untrusted: $flow" ;; esac
    # Another environment, and no environment: PROBLEM, untrusted, no index, and check d still runs.
    for name in staging none; do
        if [ "$name" = none ]; then
            make_env_bundle "$work/flow-bad.json" '1.3.6.1.4.1.57264.1.21=ASN1:UTF8String:https://github.com/o/r/actions/runs/1/attempts/1' || fail "could not make a bundle"
        else
            make_env_bundle "$work/flow-bad.json" '1.3.6.1.4.1.57264.1.21=ASN1:UTF8String:https://github.com/o/r/actions/runs/1/attempts/1' \
                "1.3.6.1.4.1.57264.1.23=ASN1:UTF8String:$name" || fail "could not make a bundle"
        fi
        flow="$(rw_flow "$work/flow-bad.json")"
        case "$flow" in *"PROBLEM    c: v1.2.3: the signing certificate does not name the environment release ("*) ;; *) fail "section c ($name): no problem for the environment: $flow" ;; esac
        case "$flow" in *"FILE untrusted"*) ;; *) fail "section c ($name): the release was not marked untrusted: $flow" ;; esac
        case "$flow" in *"FILE index"*) fail "section c ($name): the release kept its index: $flow" ;; esac
        case "$flow" in *"c: v1.2.3: SHA256SUMS verifies"*) fail "section c ($name): the release counted as good: $flow" ;; esac
        case "$flow" in *"d: v1.2.3"*) ;; *) fail "section c ($name): check d did not run after the problem: $flow" ;; esac
    done
    # A finding of the asset checks is shown next to it.
    flow="$(rw_flow "$work/flow-bad.json" "$(printf 'e%.0s' {1..64})  extra.txt")"
    case "$flow" in *"listed in SHA256SUMS but missing"*) ;; *) fail "section c: the asset findings were not shown next to the environment problem: $flow" ;; esac
    # A bundle of another form, and a certificate that cannot be read, after cosign said yes: PROBLEM, never NOT CHECKED.
    jq '{verificationMaterial: {x509CertificateChain: {certificates: [.verificationMaterial.certificate]}}}' "$work/flow-good.json" >"$work/flow-form.json"
    printf '{"verificationMaterial":{"certificate":{"rawBytes":"bm90IGEgY2VydGlmaWNhdGU="}}}' >"$work/flow-unreadable.json"
    for b in flow-form flow-unreadable; do
        flow="$(rw_flow "$work/$b.json")"
        case "$flow" in *"PROBLEM    c: v1.2.3: the signing certificate cannot be read, or the bundle does not have exactly the form the release job writes"*) ;; *) fail "section c ($b): no problem: $flow" ;; esac
        case "$flow" in *"NOT CHECKED c:"*) fail "section c ($b): reported as not checked: $flow" ;; esac
        case "$flow" in *"FILE untrusted"*) ;; *) fail "section c ($b): not marked untrusted: $flow" ;; esac
        case "$flow" in *"FILE index"*) fail "section c ($b): the release kept its index: $flow" ;; esac
    done
fi

# --- release-watch.sh, the parts that decide what is a problem -------------------------------------
# Rows of the release list: a release named like a row type is still a release, and a mutable one is a PROBLEM.
cat >"$work/releases.json" <<'JSON'
[
 {"tag_name":"ASSETS-x","draft":false,"prerelease":false,"immutable":true,"assets":[]},
 {"tag_name":"ASSET","draft":false,"prerelease":false,"immutable":true,"assets":[]},
 {"tag_name":"REL","draft":false,"prerelease":false,"immutable":true,"assets":[]},
 {"tag_name":"v1.0.0","draft":false,"prerelease":false,"immutable":true,"assets":[{"name":"run.sh","digest":"sha256:aa"}]},
 {"tag_name":"v1.1.0","draft":false,"prerelease":false,"immutable":false,"assets":[]},
 {"tag_name":"v1.2.0","draft":false,"prerelease":false,"assets":[]}
]
JSON
jq -r "$RW_RELEASES_JQ" "$work/releases.json" >"$work/releases.rows"
rows_out="$(rw_process_releases "$work/releases.rows")"
for odd in ASSETS-x ASSET REL; do
    case "$rows_out" in *"PROBLEM    a: release tag '$odd' is not vX.Y.Z"*) ;; *) fail "release '$odd' was not reported: $rows_out" ;; esac
done
case "$rows_out" in *"PROBLEM    a: release v1.1.0 is not immutable"*) ;; *) fail "a mutable release is not a PROBLEM: $rows_out" ;; esac
case "$rows_out" in *"NOT CHECKED a: GitHub does not report whether release v1.2.0 is immutable"*) ;; *) fail "unknown immutability is not 'not checked': $rows_out" ;; esac
case "$rows_out" in *"v1.0.0 is not immutable"*) fail "an immutable release was reported: $rows_out" ;; esac
rw_process_releases "$work/releases.rows" >/dev/null
[ "$(tr '\n' ' ' <"$RW_TMP/rel-versions.txt")" = "1.0.0 1.1.0 1.2.0 " ] || fail "rel-versions.txt wrong: $(cat "$RW_TMP/rel-versions.txt")"
[ "$(cat "$RW_TMP/assets.tsv")" = "$(printf 'v1.0.0\trun.sh\tsha256:aa')" ] || fail "assets.tsv wrong"
# Dates and ages (no date(1) options: they differ between systems).
[ "$(rw_iso_epoch 1970-01-01T00:00:00Z)" = 0 ] || fail "rw_iso_epoch of the epoch"
[ "$(rw_iso_epoch 2000-03-01T00:00:00Z)" = 951868800 ] || fail "rw_iso_epoch 2000-03-01"
[ "$(rw_iso_epoch 2026-12-19T12:00:00Z)" = 1797681600 ] || fail "rw_iso_epoch 2026-12-19"
[ "$(rw_openssl_epoch 'Dec 19 12:00:00 2026 GMT')" = 1797681600 ] || fail "rw_openssl_epoch"
[ "$(rw_openssl_epoch 'Feb  9 01:02:03 2024 GMT')" = 1707440523 ] || fail "rw_openssl_epoch with a padded day"
if rw_iso_epoch '2026-12-19 12:00:00' >/dev/null; then fail "rw_iso_epoch accepted a bad date"; fi
if rw_openssl_epoch 'Dec 19 12:00:00 2026 PST' >/dev/null; then fail "rw_openssl_epoch accepted a bad zone"; fi
now_e=1797681600
[ "$(rw_run_age $((now_e - 86 * 86400)) "$now_e")" = old ] || fail "a certificate of 86 days is not old"
[ "$(rw_run_age $((now_e - 84 * 86400)) "$now_e")" = recent ] || fail "a certificate of 84 days is not recent"
if [ -f "$work/bundle-ok.json" ]; then
    nb="$(rw_cert_not_before "$work/bundle-ok.json")" || fail "rw_cert_not_before failed"
    [ "$(rw_run_age "$nb" "$(date +%s)")" = recent ] || fail "a new test certificate is old"
fi
# A running release run defers the check only on its first attempt and within 3 hours of the publish job's start.
[ "$(rw_iso_epoch 2026-12-19T15:00:00Z)" = 1797692400 ] || fail "now for the defer tests"
now_d=1797692400
rw_defer_ok 1 2026-12-19T14:00:00Z "$now_d" || fail "a fresh first attempt does not defer"
if rw_defer_ok 2 2026-12-19T14:00:00Z "$now_d"; then fail "a re-run attempt deferred"; fi
if rw_defer_ok 1 2026-12-19T11:59:00Z "$now_d"; then fail "a publish job older than 3 hours deferred"; fi
if rw_defer_ok 1 '' "$now_d"; then fail "a job without a start time deferred"; fi
if rw_defer_ok 1 2026-12-19T16:00:00Z "$now_d"; then fail "a job that starts in the future deferred"; fi
# The changelog is the reference for releases that must exist: [Unreleased] and other text are ignored.
cat >"$work/CHANGELOG.md" <<'LOG'
# Changelog
## [Unreleased]
## [2.0.0](https://example.invalid) - 2026-01-01
## [1.1.0-rc.1] - 2025-12-01
## [1.0.0] - 2025-11-01
## [not a version]
LOG
printf '1.0.0\n' >"$work/have-versions.txt"
[ "$(rw_changelog_missing "$work/CHANGELOG.md" "$work/have-versions.txt" | tr '\n' ' ')" = "1.1.0-rc.1 2.0.0 " ] || fail "changelog sections without a tag or release were not found"
# Approvals: only an array with an approved entry for the release environment counts.
appr() { printf '%s' "$1" >"$work/appr.json"; rc=0; rw_approved "$work/appr.json" || rc=$?; echo "$rc"; }
[ "$(appr '[{"state":"approved","environments":[{"name":"release"}]}]')" = 0 ] || fail "a good approval was refused"
for bad in '[]' 'null' '{}' '{"state":"approved"}' '[{"state":"rejected","environments":[{"name":"release"}]}]' \
    '[{"state":"approved","environments":[{"name":"other"}]}]' '[{"state":"approved"}]' '[1,"x",null]' '"approved"' '{"message":"Not Found"}'; do
    [ "$(appr "$bad")" = 1 ] || fail "approvals answer '$bad' was not 'not approved'"
done
[ "$(appr 'not json')" = 2 ] || fail "unreadable approvals were not 'not checked'"
# Fallback tags: a known digest is fine; if a release's files could not be read it is "not checked", never "unexpected".
printf 'sha256:%s\n' "$(printf 'c%.0s' {1..64})" >"$work/index-digests"
printf '1.0.0 sha256:%s\n' "$(printf 'c%.0s' {1..64})" >"$work/known-ok"
printf '1.0.0 sha256:%s\n1.1.0 -\n' "$(printf 'c%.0s' {1..64})" >"$work/known-unread"
printf '1.0.0 sha256:%s\n1.1.0 !\n' "$(printf 'c%.0s' {1..64})" >"$work/known-bad"
tag_c="sha256-$(printf 'c%.0s' {1..64})"
tag_d="sha256-$(printf 'd%.0s' {1..64})"
[ "$(rw_fallback_verdict "$tag_c" "$work/index-digests" "$work/known-unread")" = known ] || fail "a known fallback tag"
[ "$(rw_fallback_verdict "$tag_d" "$work/index-digests" "$work/known-ok")" = unexpected ] || fail "an unexplained fallback tag"
[ "$(rw_fallback_verdict "$tag_d" "$work/index-digests" "$work/known-unread")" = unknown ] || fail "a fallback tag next to an unread release is not 'not checked'"
[ "$(rw_fallback_verdict "$tag_d" "$work/index-digests" "$work/known-bad")" = skip ] || fail "a fallback tag next to a release with a problem"
# Check e never says "ok" for a tag it did not compare because the release already has a PROBLEM.
rw_reg() { # rw_reg KNOWN_FILE DIGEST [TAG]: prints check e for GHCR with release 1.0.0 (and TAG), every tag at DIGEST
    cp "$1" "$RW_TMP/known.txt"
    cp "$work/index-digests" "$RW_TMP/index-digests.txt"
    (
        # shellcheck disable=SC2329 # called by rw_check_registry
        rw_registry_setup() { return 0; }
        # shellcheck disable=SC2329
        rw_registry_tags() { printf '%s\n' 1.0 1.0.0 ${extra_tag:+"$extra_tag"} >"$RW_TMP/tags-$1.txt"; }
        # shellcheck disable=SC2329
        rw_tag_digest() { printf '%s\n' "$reg_digest"; }
        extra_tag="${3:-}" reg_digest="$2"
        rw_check_registry ghcr.io
    )
}
printf '1.0.0 !\n' >"$work/known-problem"
good_digest="$(cat "$work/index-digests")"
reg="$(rw_reg "$work/known-ok" "$good_digest")"
case "$reg" in "ok  "*"exactly the expected set, each at its release's digest") ;; *) fail "check e: good tags are not ok: $reg" ;; esac
reg="$(rw_reg "$work/known-ok" "sha256:$(printf 'd%.0s' {1..64})")"
case "$reg" in "PROBLEM    e: ghcr.io: tags at the wrong digest: 1.0 1.0.0") ;; *) fail "check e: a wrong digest: $reg" ;; esac
reg="$(rw_reg "$work/known-problem" "sha256:$(printf 'd%.0s' {1..64})")"
[ "$reg" = "note       e: ghcr.io: 2 tags not compared, because a release was reported above" ] || fail "check e: tags of a release with a problem: $reg"
reg="$(rw_reg "$work/known-problem" "$good_digest" "$tag_d")"
[ "$reg" = "note       e: ghcr.io: 3 tags not compared, because a release was reported above" ] || fail "check e: an attestation tag next to a release with a problem: $reg"
# GitHub attestation tags are indexes of Sigstore bundles and nothing else.
bundle='application/vnd.dev.sigstore.bundle.v0.3+json'
idx() { jq -cn --arg t "$1" --arg m "$2" '{mediaType: $m, manifests: [{mediaType: "application/vnd.oci.image.manifest.v1+json", artifactType: $t}]}' >"$work/idx.json"; }
idx "$bundle" application/vnd.oci.image.index.v1+json; rw_is_bundle_index "$work/idx.json" || fail "a Sigstore bundle index was refused"
idx 'application/vnd.dev.sigstore.bundle+json;version=0.3' application/vnd.oci.image.index.v1+json; rw_is_bundle_index "$work/idx.json" || fail "the older bundle media type was refused"
idx 'application/vnd.evil' application/vnd.oci.image.index.v1+json; if rw_is_bundle_index "$work/idx.json"; then fail "another artifact type was accepted"; fi
idx "$bundle" application/vnd.oci.image.manifest.v1+json; if rw_is_bundle_index "$work/idx.json"; then fail "a manifest was accepted as an index"; fi
printf '{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}' >"$work/idx.json"; if rw_is_bundle_index "$work/idx.json"; then fail "an empty index was accepted"; fi
printf '{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"x"}]}' >"$work/idx.json"; if rw_is_bundle_index "$work/idx.json"; then fail "an entry without an artifact type was accepted"; fi
# cosign's message can hold chosen names: clear verification failures win, network words must be whole words.
verdict() { printf '%s\n' "$1" >"$work/cosign.err"; rw_cosign_verdict "$work/cosign.err"; }
[ "$(verdict 'Error: no matching signatures: expected SAN value "x EOF", got "y"')" = problem ] || fail "verdict 1"
[ "$(verdict 'Error: no signatures found for image evil-429-name, dial tcp: no such host')" = problem ] || fail "verdict 2"
[ "$(verdict 'Error: none of the expected identities matched, got subjects [evil EOF 429 no such host]')" = problem ] || fail "verdict 3"
[ "$(verdict 'Error: subject evil-EOF-name was refused')" = problem ] || fail "verdict 4"
[ "$(verdict 'Error: got issuer abc429def')" = problem ] || fail "verdict 5"
[ "$(verdict 'Error: got issuer abc429')" = problem ] || fail "verdict 5b"
[ "$(verdict 'Error: got subject evilEOF')" = problem ] || fail "verdict 5c"
[ "$(verdict 'Error: Get "https://ghcr.io/v2/": dial tcp: lookup ghcr.io: no such host')" = unreachable ] || fail "verdict 6"
[ "$(verdict 'Error: unexpected EOF')" = unreachable ] || fail "verdict 7"
[ "$(verdict 'GET https://registry: TOOMANYREQUESTS: too many requests')" = unreachable ] || fail "verdict 8"
[ "$(verdict 'Error: something else entirely')" = problem ] || fail "verdict 9"
# Registry paging: no Link header ends the list; a Link header with no next path cannot be read.
printf 'HTTP/2 200\r\nlink: </v2/o/r/tags/list?last=a&n=100>; rel="next"\r\n\r\n' >"$work/h1"
[ "$(rw_next_link "$work/h1")" = '/v2/o/r/tags/list?last=a&n=100' ] || fail "rw_next_link missed the next path"
printf 'HTTP/2 200\r\ncontent-type: x\r\n\r\n' >"$work/h2"
rw_next_link "$work/h2" >"$work/next.out" || fail "a last page was refused"
[ ! -s "$work/next.out" ] || fail "a last page gave a next path"
for odd in 'link: </v2/x?last=a>; rel=next' 'Link: </v2/x?last=a>; rel="prev"' 'link: garbage'; do
    printf 'HTTP/2 200\r\n%s\r\n\r\n' "$odd" >"$work/h3"
    rc=0
    rw_next_link "$work/h3" >/dev/null || rc=$?
    [ "$rc" = 2 ] || fail "a Link header without a next path was not 'not checked': $odd"
done
# Tag signatures: SSH only, against the allowed signers. A fake gpg that approves everything must not help.
if command -v ssh-keygen >/dev/null 2>&1 && command -v git >/dev/null 2>&1; then
    tg="$work/tagrepo"
    git init --quiet --bare "$tg"
    gitc() { git -C "$tg" -c user.name=t -c user.email=t@example.invalid "$@"; }
    empty_tree="$(git -C "$tg" hash-object -t tree -w /dev/null)"
    commit_id="$(gitc commit-tree "$empty_tree" -m c)"
    ssh-keygen -q -t ed25519 -N '' -f "$work/sk" -C t >/dev/null
    ssh-keygen -q -t ed25519 -N '' -f "$work/sk2" -C t >/dev/null
    printf '* namespaces="git" %s\n' "$(cut -d' ' -f1,2 "$work/sk.pub")" >"$work/signers-ok"
    printf '* namespaces="git" %s\n' "$(cut -d' ' -f1,2 "$work/sk2.pub")" >"$work/signers-other"
    git -C "$tg" update-ref refs/heads/main "$commit_id"
    gitc -c gpg.format=ssh -c "user.signingkey=$work/sk" tag -s -a -m signed good "$commit_id"
    gitc tag -a -m unsigned plain "$commit_id"
    rw_tag_ssh_verified "$tg" good "$work/signers-ok" || fail "a good SSH-signed tag was refused"
    if rw_tag_ssh_verified "$tg" good "$work/signers-other"; then fail "a tag signed by another key was accepted"; fi
    if rw_tag_ssh_verified "$tg" plain "$work/signers-ok"; then fail "an unsigned tag was accepted"; fi
    # An OpenPGP-style signature on a tag object: a gpg that always says "good" would accept it.
    mkdir "$work/fakegpg"
    printf '#!/bin/sh\necho "[GNUPG:] NEWSIG"\necho "[GNUPG:] GOODSIG 0000000000000000 x"\necho "[GNUPG:] VALIDSIG 0000000000000000 2026-01-01 0 0 0 0 0 0 0000000000000000"\nexit 0\n' >"$work/fakegpg/gpg"
    chmod +x "$work/fakegpg/gpg"
    printf 'object %s\ntype commit\ntag pgp\ntagger t <t@example.invalid> 1 +0000\n\nmsg\n-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n' "$commit_id" >"$work/pgp-tag"
    pgp_id="$(git -C "$tg" hash-object -t tag -w --literally "$work/pgp-tag")"
    git -C "$tg" update-ref refs/tags/pgp "$pgp_id"
    # The same with the SSH marker line pasted into the message: only the switched-off programs stop it.
    printf 'object %s\ntype commit\ntag pgp2\ntagger t <t@example.invalid> 1 +0000\n\n-----BEGIN SSH SIGNATURE-----\n-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n' "$commit_id" >"$work/pgp-tag2"
    git -C "$tg" update-ref refs/tags/pgp2 "$(git -C "$tg" hash-object -t tag -w --literally "$work/pgp-tag2")"
    if PATH="$work/fakegpg:$PATH" git -C "$tg" tag -v pgp >/dev/null 2>&1 && PATH="$work/fakegpg:$PATH" git -C "$tg" tag -v pgp2 >/dev/null 2>&1; then
        if PATH="$work/fakegpg:$PATH" rw_tag_ssh_verified "$tg" pgp "$work/signers-ok"; then fail "an OpenPGP-signed tag was accepted"; fi
        if PATH="$work/fakegpg:$PATH" rw_tag_ssh_verified "$tg" pgp2 "$work/signers-ok"; then fail "an OpenPGP-signed tag with a pasted SSH marker was accepted"; fi
    else
        echo "release-selftest: note: this git ignores the fake gpg; the OpenPGP test was skipped" >&2
    fi
else
    echo "release-selftest: note: no ssh-keygen or git; the tag signature tests were skipped" >&2
fi

bash -n "$run"
if command -v shellcheck >/dev/null 2>&1; then shellcheck -s bash "$run"; fi

out="$("$bash_bin" "$run" version)"
case "$out" in "seraf $version commit "*) ;; *) fail "version printed '$out'" ;; esac

# The environment cannot replace baked values.
env_out="$(IMAGE_DIGEST="sha256:$(printf 'f%.0s' {1..64})" RELEASE_VERSION=9.9.9 CERT_IDENTITY=x "$bash_bin" "$run" version)"
[ "$env_out" = "$out" ] || fail "environment changed baked values: '$env_out'"

# Settings are validated.
if SERAF_REGISTRY=evil.example "$bash_bin" "$run" version >/dev/null 2>&1; then fail "bad SERAF_REGISTRY accepted"; fi
if SERAF_CONTAINER_NAME='a b;rm' "$bash_bin" "$run" version >/dev/null 2>&1; then fail "bad SERAF_CONTAINER_NAME accepted"; fi
if SERAF_PORT=70000 "$bash_bin" "$run" version >/dev/null 2>&1; then fail "bad SERAF_PORT accepted"; fi
if SERAF_BIND='1.2.3.4;x' "$bash_bin" "$run" version >/dev/null 2>&1; then fail "bad SERAF_BIND accepted"; fi
if "$bash_bin" "$run" install-cli --skip-verify >/dev/null 2>&1; then fail "unknown flag accepted"; fi

# No cosign: verify and deploy must fail before touching anything.
mkdir "$work/nocosign"
for t in docker curl; do printf '#!/bin/sh\necho "unexpected %s call" >&2\nexit 99\n' "$t" >"$work/nocosign/$t"; chmod +x "$work/nocosign/$t"; done
for sub in verify deploy; do
    if err="$(SERAF_SERVER_NAMES=ci.example.org PATH="$work/nocosign:/usr/bin:/bin" "$bash_bin" "$run" "$sub" 2>&1)"; then fail "$sub passed without cosign"; fi
    case "$err" in *cosign*) ;; *) fail "$sub error does not mention cosign: $err" ;; esac
    case "$err" in *"unexpected"*) fail "$sub called docker or curl before checking cosign" ;; esac
done

# deploy with fake docker and cosign: Docker lists Docker Hub images without "docker.io/" in
# RepoDigests, and that short form must be accepted; a different digest must be refused.
digest="$(sed -n "s/^readonly IMAGE_DIGEST='\(.*\)'$/\1/p" "$run")"
commit="$(sed -n "s/^readonly RELEASE_COMMIT='\(.*\)'$/\1/p" "$run")"
fakedocker() { # fakedocker DIR REPO_DIGEST
    mkdir -p "$1"
    cat >"$1/cosign" <<'FAKE'
#!/bin/sh
if [ "$1" = version ]; then echo "GitVersion:    v3.1.6"; fi
exit 0
FAKE
    cat >"$1/docker" <<FAKE
#!/bin/sh
case "\$1 \$2" in
    "image inspect")
        case "\$*" in
            *RepoDigests*) echo '["$2"]' ;;
            *image.version*) echo '$version' ;;
            *image.revision*) echo '$commit' ;;
        esac ;;
    "container inspect")
        if [ -e "$1/gone" ]; then exit 1; fi
        if [ -n "\${FAKE_OLD_ARGS:-}" ]; then # a previous container exists; --format asks for its arguments
            case "\$*" in
                *ExitCode*) if [ -e "$1/stopped" ]; then echo "\${FAKE_OLD_AFTER-exited 0}"; else echo "running 0"; fi ;;
                *State.Status*) if [ -e "$1/stopped" ]; then echo exited; else echo "\${FAKE_OLD_STATUS:-running}"; fi ;;
                *--format*) echo "\$FAKE_OLD_ARGS" ;;
            esac
            exit 0
        fi
        exit 1 ;;
    "inspect --format") echo "\${FAKE_STATE_STATUS:-running}" ;; # docker inspect: container status
    "logs "*) echo "\${FAKE_LOGS-INFO admin UI listening}" ;;
    "exec "*) echo "\${FAKE_STATE:-sealed}" ;; # the next-step probe: serafd health
    "stop "*)
        echo "\$@" >>"$1/calls"
        : >"$1/stopped"
        if [ -n "\${FAKE_STOP_KILLS:-}" ]; then kill -s "\$FAKE_STOP_KILLS" "\$PPID"; fi # Ctrl-C, lost connection
        exit "\${FAKE_STOP_RC:-0}" ;;
    "rm "*)
        echo "\$@" >>"$1/calls"
        if [ -n "\${FAKE_RM_FAILS:-}" ]; then # Docker is removing it already: gone | stuck
            if [ "\$FAKE_RM_FAILS" = gone ]; then : >"$1/gone"; fi
            echo "removal is already in progress" >&2
            exit 1
        fi ;;
    *) echo "\$@" >>"$1/calls" ;;
esac
FAKE
    chmod +x "$1/cosign" "$1/docker"
}
fakedocker "$work/fd-ok" "bahadirsahin/serafd@$digest"
SERAF_SERVER_NAMES=ci.example.org PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy >/dev/null || fail "deploy refused the short Docker Hub RepoDigests form"
grep -q -- '--pull=never' "$work/fd-ok/calls" || fail "deploy did not start the container"
# The next step follows the daemon's state: init on a new volume, unseal on an existing one.
out="$(FAKE_STATE=uninitialized SERAF_SERVER_NAMES=ci.example.org PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy)" || fail "deploy failed"
case "$out" in *"next: docker exec -it serafd /serafd init"*) ;; *) fail "deploy on a new volume did not name init: $out" ;; esac
out="$(FAKE_STATE=sealed SERAF_SERVER_NAMES=ci.example.org PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy)" || fail "deploy failed"
case "$out" in *"next: docker exec -it serafd /serafd unseal"*) ;; *) fail "deploy on a sealed volume did not name unseal: $out" ;; esac
fakedocker "$work/fd-bad" "bahadirsahin/serafd@sha256:$(printf 'e%.0s' {1..64})"
if SERAF_SERVER_NAMES=ci.example.org PATH="$work/fd-bad:$PATH" "$bash_bin" "$run" deploy >/dev/null 2>&1; then fail "deploy accepted a different digest"; fi

# Server names: deploy needs at least one, validates each, and passes them as repeated
# --server-name arguments after the serafd command.
if err="$(PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy 2>&1)"; then fail "deploy started without server names"; fi
case "$err" in *"at least one server name"*SERAF_SERVER_NAMES=*--server-name*) ;; *) fail "missing-names error is unclear: $err" ;; esac
rm -f "$work/fd-ok/calls"
SERAF_SERVER_NAMES='ci.example.org,10.0.0.7' PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name '::1' --server-name=ci.example.org --server-name runner.internal >/dev/null \
    || fail "deploy refused valid server names"
case "$(cat "$work/fd-ok/calls")" in
    *" serve --server-name ci.example.org --server-name 10.0.0.7 --server-name ::1 --server-name runner.internal") ;;
    *) fail "unexpected docker run arguments: $(cat "$work/fd-ok/calls")" ;;
esac
rm -f "$work/fd-ok/calls"
PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example --server-name b.example >/dev/null || fail "deploy refused --server-name flags"
case "$(cat "$work/fd-ok/calls")" in *" serve --server-name a.example --server-name b.example") ;; *) fail "flag-only arguments wrong" ;; esac
long_label="$(printf 'a%.0s' {1..64})"
# shellcheck disable=SC2016 # the literal "$(id)" is the point of the test
for bad in 'a b' '*.example.org' '-bad.example' 'x;rm -rf /' '$(id)' "$long_label.example" '300.1.1.1' '--privileged' 'example.org.' '[::1]' 'fe80::1%eth0'; do
    rm -f "$work/fd-ok/calls"
    if PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name "$bad" >/dev/null 2>&1; then fail "deploy accepted --server-name '$bad'"; fi
    if SERAF_SERVER_NAMES="$bad" PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy >/dev/null 2>&1; then fail "deploy accepted SERAF_SERVER_NAMES '$bad'"; fi
    [ ! -e "$work/fd-ok/calls" ] || fail "docker ran for invalid name '$bad'"
done
if SERAF_SERVER_NAMES='a,,b' PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy >/dev/null 2>&1; then fail "empty element in SERAF_SERVER_NAMES accepted"; fi
if PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example --privileged >/dev/null 2>&1; then fail "deploy accepted an unknown option"; fi
if SERAF_SERVER_NAMES=$'a.example\nb.example' PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy >/dev/null 2>&1; then fail "newline in SERAF_SERVER_NAMES accepted"; fi
if PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name >/dev/null 2>&1; then fail "deploy accepted --server-name without a value"; fi
if PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name= >/dev/null 2>&1; then fail "deploy accepted an empty --server-name="; fi
[ ! -e "$work/fd-ok/calls" ] || fail "docker ran for an invalid server-name input"

# The docker run arguments without the UI are fixed: this is the golden line. Nothing about --ui may
# change them.
rm -f "$work/fd-ok/calls"
PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example >/dev/null || fail "plain deploy failed"
golden="run -d --pull=never --name serafd --restart unless-stopped --stop-timeout 30 --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /run:rw,noexec,nosuid,size=1m,mode=0700,uid=65532,gid=65532 --tmpfs /tmp:rw,noexec,nosuid,size=8m,mode=0700,uid=65532,gid=65532 --pids-limit 256 --memory 256m --memory-swap 256m --ulimit core=0 -p 8443:8443 -v serafd-data:/data docker.io/bahadirsahin/serafd@$digest serve --server-name a.example"
[ "$(grep '^run ' "$work/fd-ok/calls")" = "$golden" ] || fail "docker run arguments without --ui changed: $(grep '^run ' "$work/fd-ok/calls")"
rm -f "$work/fd-ok/calls"
SERAF_UI=0 PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example >/dev/null || fail "deploy with SERAF_UI=0 failed"
[ "$(grep '^run ' "$work/fd-ok/calls")" = "$golden" ] || fail "SERAF_UI=0 changed the docker run arguments"

# Enrollment limits: passed only when set (the golden line above has none), each checked against
# serafd's own range, also for install-cli, verify and version.
limits() { # limits TOTAL PER_SOURCE: print what follows the server name in the docker run line
    rm -f "$work/fd-ok/calls"
    SERAF_ENROLL_LIMIT="$1" SERAF_ENROLL_LIMIT_PER_SOURCE="$2" PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example >/dev/null || fail "deploy refused the enrollment limits '$1' '$2'"
    sed -n 's/^run .* serve --server-name a\.example//p' "$work/fd-ok/calls"
}
[ "$(limits '' '')" = "" ] || fail "empty enrollment limits were passed on"
[ "$(limits 1 '')" = " --enroll-limit 1" ] || fail "SERAF_ENROLL_LIMIT=1 was not passed on"
[ "$(limits '' 60)" = " --enroll-limit-per-source 60" ] || fail "SERAF_ENROLL_LIMIT_PER_SOURCE=60 was not passed on"
[ "$(limits 600 1)" = " --enroll-limit 600 --enroll-limit-per-source 1" ] || fail "both enrollment limits were not passed on"
rm -f "$work/fd-ok/calls"
for var in SERAF_ENROLL_LIMIT:601 SERAF_ENROLL_LIMIT:1000 SERAF_ENROLL_LIMIT_PER_SOURCE:61 SERAF_ENROLL_LIMIT_PER_SOURCE:100; do
    if env "${var%%:*}=${var#*:}" PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example >/dev/null 2>&1; then fail "deploy accepted $var"; fi
done
for bad in 0 -1 +5 010 1.5 abc ' 5' '5 --ui' '5;id' $'5\n6' 99999999999999999999; do
    for var in SERAF_ENROLL_LIMIT SERAF_ENROLL_LIMIT_PER_SOURCE; do
        if err="$(env "$var=$bad" PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example 2>&1)"; then fail "deploy accepted $var='$bad'"; fi
        case "$err" in *"$var must be a number from 1 to "*) ;; *) fail "the error for $var='$bad' is unclear: $err" ;; esac
    done
done
[ ! -e "$work/fd-ok/calls" ] || fail "docker ran for an invalid enrollment limit"
if SERAF_ENROLL_LIMIT=0 "$bash_bin" "$run" version >/dev/null 2>&1; then fail "version accepted a bad SERAF_ENROLL_LIMIT"; fi
if SERAF_ENROLL_LIMIT_PER_SOURCE=0 "$bash_bin" "$run" version >/dev/null 2>&1; then fail "version accepted a bad SERAF_ENROLL_LIMIT_PER_SOURCE"; fi
# A redeploy without a limit that the old container had says so, for each limit on its own.
old='serve --server-name a.example --enroll-limit 50 --enroll-limit-per-source 20'
deploy_old() { FAKE_OLD_ARGS="$1" PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example; }
out="$(deploy_old "$old")" || fail "redeploy without limits failed"
case "$out" in *"set SERAF_ENROLL_LIMIT to keep it"*"set SERAF_ENROLL_LIMIT_PER_SOURCE to keep it"*) ;; *) fail "redeploy did not name the dropped limits: $out" ;; esac
out="$(SERAF_ENROLL_LIMIT=50 deploy_old "$old")" || fail "redeploy with one limit failed"
case "$out" in *"set SERAF_ENROLL_LIMIT to keep it"*) fail "redeploy named a limit that is set" ;; *"set SERAF_ENROLL_LIMIT_PER_SOURCE to keep it"*) ;; *) fail "redeploy did not name the one dropped limit: $out" ;; esac
out="$(deploy_old 'serve --enroll-limit=50 --server-name a.example --enroll-limit-per-source=20')" || fail "redeploy failed"
case "$out" in *"set SERAF_ENROLL_LIMIT to keep it"*"set SERAF_ENROLL_LIMIT_PER_SOURCE to keep it"*) ;; *) fail "redeploy missed limits written with '=': $out" ;; esac
out="$(deploy_old 'serve --server-name a.example --enroll-limit-per-source 20')" || fail "redeploy failed"
case "$out" in *"set SERAF_ENROLL_LIMIT to keep it"*) fail "redeploy named a limit the old container did not have" ;; esac
out="$(deploy_old 'serve --server-name a.example')" || fail "redeploy failed"
case "$out" in *"enrollment limit"*) fail "redeploy spoke of limits although there were none: $out" ;; esac

# A redeploy stops the old container before it removes it, and warns when that was not a clean stop.
# The deploy goes on in every case. redeploy WARNING(yes|no) WHAT [NAME=VALUE]...
redeploy() {
    local want="$1" what="$2" got=no
    shift 2
    rm -f "$work/fd-ok/calls" "$work/fd-ok/stopped" "$work/fd-ok/gone"
    out="$(env FAKE_OLD_ARGS=serve "$@" PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example 2>"$work/redeploy.err")" || fail "redeploy failed: $what"
    case "$(cat "$work/redeploy.err")" in *"did not stop cleanly"*"docker exec serafd /serafd access verify"*) got=yes ;; esac
    [ "$got" = "$want" ] || fail "redeploy, $what: warning=$got, expected $want: $(cat "$work/redeploy.err")"
    # The image is pulled before the stop, so the server is away only for a moment.
    [ "$(cut -d' ' -f1-4 "$work/fd-ok/calls")" = "pull --quiet docker.io/bahadirsahin/serafd@$digest
stop -t 30 serafd
rm -f serafd
run -d --pull=never --name" ] || fail "redeploy, $what: wrong order of docker calls: $(cat "$work/fd-ok/calls")"
}
redeploy no "clean stop"
redeploy yes "killed after the timeout" FAKE_OLD_AFTER="exited 137"
redeploy yes "stopped with an error" FAKE_OLD_AFTER="exited 1"
redeploy yes "docker stop failed" FAKE_STOP_RC=1 FAKE_OLD_AFTER="running 0"
redeploy yes "paused container that was killed" FAKE_OLD_STATUS=paused FAKE_OLD_AFTER="exited 137"
redeploy no "started with --rm, gone after the stop" FAKE_OLD_AFTER="" FAKE_RM_FAILS=gone
redeploy no "started with --rm, being removed" FAKE_OLD_AFTER="removing 0" FAKE_RM_FAILS=gone
for sig in HUP INT TERM; do redeploy no "SIG$sig during the stop" FAKE_STOP_KILLS="$sig"; done
for status in created exited dead restarting; do
    redeploy no "old container was $status" FAKE_OLD_STATUS="$status" FAKE_OLD_AFTER="exited 137"
done
rm -f "$work/fd-ok/calls" "$work/fd-ok/stopped" "$work/fd-ok/gone"
if err="$(FAKE_OLD_ARGS=serve FAKE_RM_FAILS=stuck PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example 2>&1)"; then fail "deploy went on although the old container could not be removed"; fi
case "$err" in *"removal is already in progress"*) ;; *) fail "a failed removal hides Docker's error: $err" ;; esac
rm -f "$work/fd-ok/calls" "$work/fd-ok/stopped"
PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example >/dev/null || fail "first deploy failed"
if grep -qE '^(stop|rm) ' "$work/fd-ok/calls"; then fail "a first deploy stopped or removed a container"; fi
for bad in 2 yes true ''; do
    if [ -n "$bad" ] && SERAF_UI="$bad" "$bash_bin" "$run" version >/dev/null 2>&1; then fail "SERAF_UI='$bad' accepted"; fi
done
# Redeploy without --ui over a container that had it: say so, once.
out="$(FAKE_OLD_ARGS='serve --server-name a.example --ui --ui-allow-uid 1000' PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example)" || fail "redeploy without --ui failed"
case "$out" in *"admin UI on; this deploy has it off"*) ;; *) fail "no note that the UI is now off: $out" ;; esac
out="$(FAKE_OLD_ARGS='serve --server-name a.example' PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example)" || fail "redeploy failed"
case "$out" in *"UI on"*) fail "UI-off note printed for a container that had no UI" ;; esac

# deploy --ui: host steps run against stubs (sudo, id, stat, getent, groupadd, usermod, install,
# systemd-tmpfiles) and a copy of run.sh whose fixed paths point into the work directory.
stubs="$work/ui-stubs"
mkdir -p "$stubs" "$work/ui-host/etc"
cat >"$stubs/id" <<'STUB'
#!/bin/sh
lookup() { for e in $FAKE_USERS; do if [ "${e%%:*}" = "$1" ]; then echo "${e#*:}"; return 0; fi; done; return 1; }
case "$1" in
    -u) if [ $# -eq 1 ]; then echo "${FAKE_ID_SELF:-1000}"; else lookup "$2"; fi ;;
    -un) echo "${FAKE_ID_NAME:-alice}" ;;
    -nG) case " ${FAKE_IN_GROUP:-} " in *" $2 "*) echo "$2 serafd-ui" ;; *) echo "$2" ;; esac ;;
    *) exit 64 ;;
esac
STUB
cat >"$stubs/sudo" <<'STUB'
#!/bin/sh
echo "sudo $*" >>"$PRIV_LOG"
exec "$@"
STUB
cat >"$stubs/stat" <<'STUB'
#!/bin/sh
[ "$1 $2" = "-c %u:%G:%a" ] || exit 64
echo "${FAKE_STAT:-65532:serafd-ui:2710}"
STUB
cat >"$stubs/getent" <<'STUB'
#!/bin/sh
[ "$1 $2" = "group serafd-ui" ] && [ "${FAKE_GROUP_EXISTS:-0}" = 1 ]
STUB
for t in groupadd usermod systemd-tmpfiles; do
    # shellcheck disable=SC2016 # the stub expands $* and $PRIV_LOG itself
    printf '#!/bin/sh\necho "%s $*" >>"$PRIV_LOG"\n' "$t" >"$stubs/$t"
done
cat >"$stubs/install" <<'STUB'
#!/bin/sh
echo "install $*" >>"$PRIV_LOG"
case "$1" in -d) exit 0 ;; esac
eval "dst=\${$#}"
eval "src=\${$(($# - 1))}"
cp "$src" "$dst"
STUB
chmod +x "$stubs"/*
uirun="$work/run-ui.sh"
uidir="$work/ui-host/dir"
conf="$work/ui-host/etc/serafd-ui.conf"
sed -e "s|^ui_dir=.*|ui_dir='$uidir'|" -e "s|^tmpfiles_conf=.*|tmpfiles_conf='$conf'|" "$run" >"$uirun"
grep -q "ui_dir='$uidir'" "$uirun" || fail "could not point ui_dir at the work directory"
grep -q "tmpfiles_conf='$conf'" "$uirun" || fail "could not point tmpfiles_conf at the work directory"
export PRIV_LOG="$work/priv.log"
export FAKE_USERS="alice:1000 bob:1001 root:0 nobody:65534 svc:1002"
uideploy() { # uideploy ARGS...: run the copy with stubs in front; the caller sets FAKE_* and SERAF_* in the environment
    PATH="$stubs:$work/fd-ok:$PATH" "$bash_bin" "$uirun" deploy "$@"
}
no_run() { if grep -q '^run ' "$work/fd-ok/calls" 2>/dev/null; then fail "the container was replaced although the $1 failed"; fi; }
uireset() { rm -rf "$uidir" "$conf" "$PRIV_LOG" "$work/fd-ok/calls"; : >"$PRIV_LOG"; }
# An outer sudo must not leak into the default-user tests; tests that need it set it per call.
unset SUDO_USER
uireset

# Arguments: --ui-user needs --ui; names are validated and must exist; root alone is refused.
# shellcheck disable=SC2016 # the literal "$(id)" is the point of the test
for bad in 'Alice' '1abc' 'a b' 'x;id' '-x' '' "$(printf 'a%.0s' {1..33})" '$(id)'; do
    if uideploy --server-name a.example --ui --ui-user "$bad" >/dev/null 2>&1; then fail "--ui-user '$bad' accepted"; fi
    if [ -n "$bad" ] && SERAF_UI_USERS="$bad" uideploy --server-name a.example --ui >/dev/null 2>&1; then fail "SERAF_UI_USERS '$bad' accepted"; fi
done
if SERAF_UI_USERS='alice,,bob' uideploy --server-name a.example --ui >/dev/null 2>&1; then fail "empty element in SERAF_UI_USERS accepted"; fi
if uideploy --server-name a.example --ui-user alice >/dev/null 2>&1; then fail "--ui-user accepted without --ui"; fi
if uideploy --server-name a.example --ui --ui-user >/dev/null 2>&1; then fail "--ui-user accepted without a value"; fi
if err="$(uideploy --server-name a.example --ui --ui-user ghost 2>&1)"; then fail "unknown user accepted"; fi
case "$err" in *"unknown user 'ghost'"*) ;; *) fail "unknown-user error is unclear: $err" ;; esac
if err="$(uideploy --server-name a.example --ui --ui-user root 2>&1)"; then fail "root as the only UI user accepted"; fi
case "$err" in *"root cannot be the only UI user"*) ;; *) fail "root-only error is unclear: $err" ;; esac
if FAKE_ID_NAME=root uideploy --server-name a.example --ui >/dev/null 2>&1; then fail "default user root accepted"; fi
if uideploy --server-name a.example --ui --ui-user nobody >/dev/null 2>&1; then fail "uid 65534 accepted"; fi
[ ! -s "$PRIV_LOG" ] && [ ! -e "$work/fd-ok/calls" ] || fail "a refused --ui input still changed something"

# Good run: one bind mount, one --ui-allow-uid per user (flags and SERAF_UI_USERS merged, no
# duplicates), every hardening flag kept, the group and directory and tmpfiles.d file created
# through sudo, each command printed.
uireset
out="$(SERAF_UI_USERS=bob uideploy --server-name ci.example.org --ui --ui-user alice --ui-user bob)" || fail "deploy --ui failed"
runline="$(grep '^run ' "$work/fd-ok/calls")"
case "$runline" in *" -v serafd-data:/data --mount type=bind,source=$uidir,target=/run/serafd-ui docker.io/bahadirsahin/serafd@$digest serve --server-name ci.example.org --ui --ui-allow-uid 1001 --ui-allow-uid 1000") ;; *) fail "deploy --ui arguments wrong: $runline" ;; esac
[ "$(printf '%s\n' "$runline" | grep -o -- ' -v ' | wc -l | tr -d ' ')" = 1 ] || fail "deploy --ui changed the data volume mount"
[ "$(printf '%s\n' "$runline" | grep -o -- ' --mount ' | wc -l | tr -d ' ')" = 1 ] || fail "deploy --ui added more than one mount"
for flag in --read-only '--user 65532:65532' '--cap-drop ALL' '--security-opt no-new-privileges:true' '--tmpfs /run:rw,noexec,nosuid,size=1m' '--tmpfs /tmp:rw,noexec,nosuid,size=8m' '--pids-limit 256' '--memory 256m' '--ulimit core=0' '-p 8443:8443' --pull=never; do
    case "$runline" in *" $flag"*) ;; *) fail "deploy --ui dropped $flag" ;; esac
done
case "$runline" in *--privileged* | *--network*host* | *--ui-socket*) fail "deploy --ui added an unexpected flag: $runline" ;; esac
for want in "sudo groupadd --system serafd-ui" "sudo usermod -aG serafd-ui alice" "sudo usermod -aG serafd-ui bob" "sudo install -d -m 2710 -o 65532 -g serafd-ui $uidir" "sudo install -m 0644 "; do
    grep -qF -- "$want" "$PRIV_LOG" || fail "missing privileged step '$want': $(cat "$PRIV_LOG")"
    case "$out" in *"+ $want"*) ;; *) fail "step '$want' was not printed before it ran: $out" ;; esac
done
[ "$(cat "$conf")" = "d $uidir 2710 65532 serafd-ui -" ] || fail "tmpfiles.d content wrong: $(cat "$conf")"
case "$out" in *"UI: run 'seraf ui --host bob@ci.example.org'"*"UI: run 'seraf ui --host alice@ci.example.org'"*"/serafd user add NAME --role admin"*) ;; *) fail "next-step lines missing: $out" ;; esac
case "$out" in *"next login"*) ;; *) fail "no note about the next login: $out" ;; esac

# As root: no sudo. SERAF_UI=1 alone is enough, the default user is the invoking account (SUDO_USER first).
uireset
out="$(FAKE_ID_SELF=0 SUDO_USER=bob SERAF_UI=1 FAKE_GROUP_EXISTS=1 FAKE_IN_GROUP=bob uideploy --server-name ci.example.org)" || fail "deploy with SERAF_UI=1 failed"
case "$(grep '^run ' "$work/fd-ok/calls")" in *"--ui --ui-allow-uid 1001") ;; *) fail "SUDO_USER was not the default UI user" ;; esac
if grep -q '^sudo ' "$PRIV_LOG"; then fail "sudo used as root"; fi
grep -q '^groupadd ' "$PRIV_LOG" && fail "groupadd ran although the group exists"
grep -q '^usermod ' "$PRIV_LOG" && fail "usermod ran for a member"
case "$out" in *"+ install -d -m 2710 -o 65532 -g serafd-ui $uidir"*) ;; *) fail "root command not printed: $out" ;; esac
out="$(FAKE_ID_NAME=alice uideploy --server-name ci.example.org --ui)" || fail "default-user deploy failed"
case "$(grep '^run ' "$work/fd-ok/calls" | tail -n 1)" in *"--ui --ui-allow-uid 1000") ;; *) fail "the default UI user is not the invoking account" ;; esac

# The directory checks: a good directory passes without a change, anything else is refused with the
# fix command and the old container is left alone.
uireset
mkdir "$uidir"
uideploy --server-name ci.example.org --ui >/dev/null || fail "a good socket directory was refused"
grep -q 'install -d' "$PRIV_LOG" && fail "an existing good directory was recreated"
for stat_out in '1000:serafd-ui:2710' '65532:users:2710' '65532:serafd-ui:2750' '65532:serafd-ui:755'; do
    uireset; mkdir "$uidir"
    if err="$(FAKE_STAT="$stat_out" uideploy --server-name ci.example.org --ui 2>&1)"; then fail "directory with $stat_out accepted"; fi
    case "$err" in *"sudo chown 65532:serafd-ui"*"sudo chmod 2710"*) ;; *) fail "no fix command for $stat_out: $err" ;; esac
    no_run "directory check ($stat_out)"
    grep -q 'chown\|chmod' "$PRIV_LOG" && fail "run.sh changed a directory it refused"
done
uireset; mkdir "$work/ui-host/real"; ln -s "$work/ui-host/real" "$uidir"
if err="$(uideploy --server-name ci.example.org --ui 2>&1)"; then fail "symlinked socket directory accepted"; fi
case "$err" in *"is a symlink"*"sudo rm"*) ;; *) fail "symlink error is unclear: $err" ;; esac
no_run "symlink check"
rm -rf "$work/ui-host/real"

# tmpfiles.d: an existing identical file is left alone; a different one is refused, not overwritten.
uireset
mkdir "$uidir"
printf 'd %s 2710 65532 serafd-ui -\n' "$uidir" >"$conf"
uideploy --server-name ci.example.org --ui >/dev/null || fail "an identical tmpfiles.d file was refused"
grep -q 'install -m 0644' "$PRIV_LOG" && fail "an identical tmpfiles.d file was rewritten"
uireset
mkdir "$uidir"
printf 'd /run/serafd-ui 0755 root root -\n' >"$conf"
if err="$(uideploy --server-name ci.example.org --ui 2>&1)"; then fail "a conflicting tmpfiles.d file was accepted"; fi
case "$err" in *"already exists with different content"*"d $uidir 2710 65532 serafd-ui -"*) ;; *) fail "tmpfiles conflict error is unclear: $err" ;; esac
[ "$(cat "$conf")" = 'd /run/serafd-ui 0755 root root -' ] || fail "the conflicting tmpfiles.d file was overwritten"
# A symlinked tmpfiles.d file is refused, even when its target has the right line.
uireset
mkdir "$uidir"
printf 'd %s 2710 65532 serafd-ui -\n' "$uidir" >"$work/ui-host/conf-target"
ln -s "$work/ui-host/conf-target" "$conf"
if uideploy --server-name ci.example.org --ui >/dev/null 2>&1; then fail "a symlinked tmpfiles.d file was accepted"; fi
no_run "tmpfiles.d symlink check"
rm -f "$work/ui-host/conf-target"
[ ! -s "$PRIV_LOG" ] || fail "a tmpfiles conflict still changed the host"
no_run "tmpfiles conflict"
# Without systemd-tmpfiles: a warning with the manual command, no file written.
uireset
sed -e "s|^tmpfiles_tool=.*|tmpfiles_tool='no-such-tmpfiles-tool'|" "$uirun" >"$work/run-notmpfiles.sh"
out="$(PATH="$stubs:$work/fd-ok:$PATH" "$bash_bin" "$work/run-notmpfiles.sh" deploy --server-name ci.example.org --ui 2>&1)" || fail "deploy --ui without systemd-tmpfiles failed"
case "$out" in *"warning: no-such-tmpfiles-tool not found"*"install -d -m 2710 -o 65532 -g serafd-ui"*) ;; *) fail "no tmpfiles warning: $out" ;; esac
[ ! -e "$conf" ] || fail "tmpfiles.d file written without systemd-tmpfiles"

# After start: serafd that exits fails the deploy with its logs; a missing "listening" line does too.
uireset
if err="$(FAKE_STATE_STATUS=exited FAKE_LOGS='serve: socket directory /run/serafd-ui is wrong' uideploy --server-name ci.example.org --ui 2>&1)"; then fail "deploy --ui passed although serafd exited"; fi
case "$err" in *"socket directory /run/serafd-ui is wrong"*) ;; *) fail "serafd's logs were not shown: $err" ;; esac
uireset
if err="$(FAKE_LOGS='starting' uideploy --server-name ci.example.org --ui 2>&1)"; then fail "deploy --ui passed without the listening line"; fi
case "$err" in *"admin UI listening"*) ;; *) fail "timeout error is unclear: $err" ;; esac

# install-cli with a fake curl that serves FILES_DIR.
fake() { # fake DIR SOURCE_DIR
    mkdir -p "$1"
    cat >"$1/curl" <<FAKE
#!/bin/sh
out=""; url=""
while [ \$# -gt 0 ]; do
    case "\$1" in -o) out="\$2"; shift 2 ;; -*) shift ;; *) url="\$1"; shift ;; esac
done
cp "$2/\$(basename "\$url")" "\$out"
FAKE
    chmod +x "$1/curl"
}
target=""
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) target=x86_64-linux ;;
    Linux-aarch64) target=aarch64-linux ;;
    Darwin-arm64) target=aarch64-macos ;;
    Darwin-x86_64) target=x86_64-macos ;;
esac
if [ -n "$target" ]; then
    archive="seraf-$version-$target.tar.gz"
    # Tampered archive: refused, nothing installed.
    mkdir "$work/bad" "$work/dest-bad"
    cp "$files/$archive" "$work/bad/$archive"
    printf 'x' >>"$work/bad/$archive"
    fake "$work/fake-bad" "$work/bad"
    if PATH="$work/fake-bad:$PATH" "$bash_bin" "$run" install-cli --dest "$work/dest-bad" >/dev/null 2>&1; then
        fail "tampered archive was installed"
    fi
    [ ! -e "$work/dest-bad/seraf" ] || fail "tampered archive left a binary behind"
    # Genuine archive: installs and starts (only where it can run: Linux x86_64 in CI).
    if [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ]; then
        mkdir "$work/dest-ok"
        fake "$work/fake-ok" "$files"
        PATH="$work/fake-ok:$PATH" "$bash_bin" "$run" install-cli --dest "$work/dest-ok" >/dev/null
        case "$("$work/dest-ok/seraf" --version)" in "seraf $version"*) ;; *) fail "installed seraf has the wrong version" ;; esac
    fi
fi
echo "release-selftest: ok"
