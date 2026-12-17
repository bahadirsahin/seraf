#!/usr/bin/env bash
# Offline self-test of the rendered run.sh (ADR 0021): nothing here talks to a registry or to GitHub.
#   release-selftest.sh FILES_DIR VERSION
# FILES_DIR holds run.sh and the archives. A fake `curl` serves them from FILES_DIR. Checks that the
# baked values cannot be overridden by the environment, that bad settings are refused, that a missing
# cosign stops `verify` and `deploy`, that `deploy --ui` validates its input and prepares the host
# (with stubbed sudo, id, stat, ...), that a tampered archive is never installed, and (on Linux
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
    "container inspect")
        if [ -n "\${FAKE_OLD_ARGS:-}" ]; then # a previous container exists; --format asks for its arguments
            case "\$*" in *--format*) echo "\$FAKE_OLD_ARGS" ;; esac
            exit 0
        fi
        exit 1 ;;
    "inspect --format") echo "\${FAKE_STATE_STATUS:-running}" ;; # docker inspect: container status
    "logs "*) echo "\${FAKE_LOGS-INFO admin UI listening}" ;;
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

# The docker run arguments without the UI are fixed: this is the golden line. Nothing about --ui may
# change them.
rm -f "$work/fd-ok/calls"
PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example >/dev/null || fail "plain deploy failed"
golden="run -d --pull=never --name serafd --restart unless-stopped --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /run:rw,noexec,nosuid,size=1m,mode=0700,uid=65532,gid=65532 --tmpfs /tmp:rw,noexec,nosuid,size=8m,mode=0700,uid=65532,gid=65532 --pids-limit 256 --memory 256m --memory-swap 256m --ulimit core=0 -p 8443:8443 -v serafd-data:/data docker.io/bahadirsahin/serafd@$digest serve --server-name a.example"
[ "$(grep '^run ' "$work/fd-ok/calls")" = "$golden" ] || fail "docker run arguments without --ui changed: $(grep '^run ' "$work/fd-ok/calls")"
rm -f "$work/fd-ok/calls"
SERAF_UI=0 PATH="$work/fd-ok:$PATH" "$bash_bin" "$run" deploy --server-name a.example >/dev/null || fail "deploy with SERAF_UI=0 failed"
[ "$(grep '^run ' "$work/fd-ok/calls")" = "$golden" ] || fail "SERAF_UI=0 changed the docker run arguments"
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
