#!/bin/sh
# Runs inside a test image, as root and without network (ADR 0032): install the release candidate, upgrade
# to the final version, remove it, and see that nothing is left.  install-test.sh PACKAGES_DIR
set -eu

fail() { echo "install-test: FAIL: $*" >&2; exit 1; }
cd "$1"
# shellcheck source=/dev/null
. /etc/os-release
machine="$(uname -m)"
if command -v dpkg >/dev/null; then
    case "$machine" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) fail "unknown machine $machine" ;; esac
    old="./seraf_9.9.9-rc.1_$arch.deb" new="./seraf_9.9.9_$arch.deb"
    add() { apt-get install -y "$1"; }
    verify() { dpkg --verify seraf; }
    remove() { apt-get purge -y seraf; }
else
    old="./seraf-9.9.9-rc.1-1.$machine.rpm" new="./seraf-9.9.9-1.$machine.rpm"
    # --disablerepo: there is no network. No option switches a signature check off.
    add() { dnf install -y --disablerepo='*' "$1"; }
    verify() { rpm --verify seraf; }
    remove() { dnf remove -y seraf; }
fi
add "$old" || fail "install"
[ "$(seraf --version)" = "seraf 9.9.9-rc.1" ] || fail "wrong version after the install"
add "$new" || fail "upgrade"
# readlink: on Fedora /usr/sbin is a link to /usr/bin and comes first in PATH.
[ "$(readlink -f "$(command -v seraf)")" = /usr/bin/seraf ] || fail "wrong place"
[ "$(seraf --version)" = "seraf 9.9.9" ] || fail "wrong version after the upgrade: the candidate must sort before the final version"
# Some images leave out documentation: a missing file there is fine, a changed one is not.
changed="$(verify | grep -v '^missing .*/usr/share/\(doc\|licenses\)/' || true)"
[ -z "$changed" ] || fail "installed files differ: $changed"
remove || fail "remove"
for f in /usr/bin/seraf /usr/share/doc/seraf /usr/share/licenses/seraf; do
    [ ! -e "$f" ] || fail "$f is left"
done
echo "install-test: ok on $PRETTY_NAME, $machine"
