#!/usr/bin/env bash
# Offline self-test of the rendered run.sh (ADR 0021): nothing here talks to a registry or to GitHub.
#   release-selftest.sh FILES_DIR VERSION
# FILES_DIR holds run.sh and the archives. A fake `curl` serves them from FILES_DIR. Checks that the
# baked values cannot be overridden by the environment, that bad settings are refused, that a missing
# cosign stops `verify` and `deploy`, that a tampered archive is never installed, and (on Linux
# x86_64) that the real archive installs and starts.
set -euo pipefail

fail() { echo "release-selftest: FAIL: $*" >&2; exit 1; }
[ $# -eq 2 ] || fail "usage: FILES_DIR VERSION"
files="$(cd "$1" && pwd)"
version="$2"
run="$files/run.sh"
[ -f "$run" ] || fail "no $run"
bash_bin="$(command -v bash)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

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
    "container inspect") exit 1 ;;
    "exec "*) echo "\${FAKE_STATE:-sealed}" ;; # the next-step probe: serafd health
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
