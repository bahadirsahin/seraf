#!/usr/bin/env bash
# Test the package scripts without a release (ADR 0032): make packages around a stand-in program, check
# them, and see that the check refuses broken ones.
#   release-linux-packages-selftest.sh OUT_DIR [deb|rpm]
# Leaves good packages of 9.9.9-rc.1 and 9.9.9 in OUT_DIR for the install test (packaging/install-test.sh).
# Needs what release-linux-packages.sh and release-linux-packages-check.sh need.
set -euo pipefail

fail() { echo "release-linux-packages-selftest: FAIL: $*" >&2; exit 1; }
[ $# -eq 1 ] || [ $# -eq 2 ] || fail "usage: OUT_DIR [deb|rpm]"
mkdir -p "$1"
out="$(cd "$1" && pwd)"
formats="${2:-deb rpm}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
sde=1700000000

# The stand-in is a shell script, so the packages of both processors run everywhere.
archives() { # archives VERSION
    local arch name
    for arch in x86_64 aarch64; do
        name="seraf-$1-$arch-linux"
        mkdir -p "$work/tree/$name" "$work/files"
        printf '#!/bin/sh\necho "seraf %s"\n' "$1" >"$work/tree/$name/seraf"
        chmod 0755 "$work/tree/$name/seraf"
        cp "$root/LICENSE" "$root/README.md" "$work/tree/$name/"
        tar -czf "$work/files/$name.tar.gz" -C "$work/tree" "$name"
    done
}
check() { "$root/scripts/release-linux-packages-check.sh" "$1" "$2" "$work/files" "$3" "$4"; } # VERSION DATE DIR FORMAT

# refused WHAT EXPECTED_MESSAGE COMMAND...: the command must fail, and for this reason.
refused() {
    local what="$1" expected="$2" err
    shift 2
    if err="$("$@" 2>&1)"; then fail "$what: was accepted"; fi
    case "$err" in *"$expected"*) ;; *) fail "$what: refused for another reason: $err" ;; esac
    echo "refused: $what"
}

for version in 9.9.9-rc.1 9.9.9; do
    archives "$version"
    "$root/scripts/release-linux-packages.sh" "$version" "$sde" "$work/files" "$out"
    for format in $formats; do check "$version" "$sde" "$out" "$format"; done
done
[ "$(find "$out" -type f | wc -l | tr -d ' ')" -eq 8 ] || fail "expected 8 packages"

# Bad input is refused.
make=("$root/scripts/release-linux-packages.sh")
for bad in '' 1.0 v1.0.0 '1.0.0;id' 1.0.0-beta; do
    refused "version '$bad'" "bad version" "${make[@]}" "$bad" "$sde" "$work/files" "$work/bad"
done
refused "no archives" "missing" "${make[@]}" 8.8.8 "$sde" "$work/files" "$work/bad"
printf '#!/bin/sh\necho "GitVersion: 0.0.1"\n' >"$work/other-nfpm"
chmod +x "$work/other-nfpm"
refused "another nfpm" "expected nfpm" env NFPM="$work/other-nfpm" "${make[@]}" 9.9.9 "$sde" "$work/files" "$work/bad"

# broken WHAT FORMAT EXPECTED_MESSAGE SED_ARGUMENT...: build with a changed template; the check of this
# format must refuse the package. Each format has its own cases, because the first failure ends a check.
broken() {
    local what="$1" format="$2" expected="$3" tree="$work/broken"
    case " $formats " in *" $format "*) ;; *) return 0 ;; esac
    shift 3
    rm -rf "$tree"
    mkdir -p "$tree/scripts" "$tree/packaging" "$tree/out"
    cp "$root/scripts/release-linux-packages.sh" "$tree/scripts/"
    sed "$@" "$root/packaging/nfpm.yaml" >"$tree/packaging/nfpm.yaml"
    if cmp -s "$root/packaging/nfpm.yaml" "$tree/packaging/nfpm.yaml"; then fail "$what: the template was not changed"; fi
    "$tree/scripts/release-linux-packages.sh" 9.9.9 "$sde" "$work/files" "$tree/out" >/dev/null || fail "$what: the broken package could not be built"
    refused "$format, $what" "$expected" check 9.9.9 "$sde" "$tree/out" "$format"
}
printf '#!/bin/sh\nexit 0\n' >"$work/script.sh"
# shellcheck disable=SC2016 # $ is sed's last line
add() { printf '$a\\\n%s\n' "$1"; } # sed: add a line at the end
for script in preinstall postinstall preremove postremove; do
    broken "$script script" deb "control files: expected" -e "$(add "scripts: {$script: $work/script.sh}")"
    broken "$script script" rpm "scripts: expected" -e "$(add "scripts: {$script: $work/script.sh}")"
done
for script in pretrans posttrans verify; do
    broken "$script script" rpm "scripts: expected" -e "s|^rpm:|rpm:\\
  scripts: {$script: $work/script.sh}|"
done
for relation in "depends requires" "recommends recommends" "suggests suggests" "conflicts conflicts" "replaces obsoletes" "provides provides"; do
    broken "${relation% *}" deb "control fields: expected" -e "$(add "${relation% *}: [other]")"
    broken "${relation% *}" rpm "${relation#* }: expected" -e "$(add "${relation% *}: [other]")"
done
for case in "writable program|s/mode: 0755, owner: root, group: root}\$/mode: 0775, owner: root, group: root}/" "setuid program|s/mode: 0755/mode: 04755/" \
    "extra file|s|^contents:|contents:\\
  - {src: $work/script.sh, dst: /etc/cron.d/seraf}|" "extra link|s|^contents:|contents:\\
  - {src: /bin/sh, dst: /usr/bin/other, type: symlink}|" "extra empty folder|s|^contents:|contents:\\
  - {dst: /opt/other, type: dir}|"; do
    broken "${case%%|*}" deb "files: expected" -e "${case#*|}"
    broken "${case%%|*}" rpm "files: expected" -e "${case#*|}"
done
broken "other owner" deb "owner names: expected" -e 's/owner: root/owner: nobody/'
broken "other owner" rpm "files: expected" -e 's/owner: root/owner: nobody/'
broken "program as a config file" deb "control files: expected" -e 's|^    dst: /usr/bin/seraf|&\
    type: config|'
broken "program as a config file" rpm "files: expected" -e 's|^    dst: /usr/bin/seraf|&\
    type: config\|noreplace|'
broken "epoch" deb "Version: expected" -e "$(add 'epoch: "1"')"
broken "epoch" rpm "header: expected" -e "$(add 'epoch: "1"')"
broken "other name" deb "Package: expected" -e 's/^name: seraf/name: serafx/'
broken "other name" rpm "header: expected" -e 's/^name: seraf/name: serafx/'
broken "build host of the machine" rpm "header: expected" -e '/buildhost/d'

# A tool that cannot answer is a failure, not "nothing found".
real_rpm="$(command -v rpm || true)"
mkdir "$work/shim"
printf '#!/bin/sh\ncase "$*" in *--scripts*) echo "unknown option" >&2; exit 1 ;; esac\nexec %s "$@"\n' "$real_rpm" >"$work/shim/rpm"
chmod +x "$work/shim/rpm"
for format in $formats; do
    if [ "$format" = rpm ]; then refused "rpm, query fails" "scripts: could not read it" env PATH="$work/shim:$PATH" "$root/scripts/release-linux-packages-check.sh" 9.9.9 "$sde" "$work/files" "$out" rpm; fi
    refused "$format, wrong date" "$([ "$format" = rpm ] && echo header || echo files): expected" check 9.9.9 1700000001 "$out" "$format"
done
# The archive changes after the packages were made. rpm notices it by the hash in its header.
echo 'echo changed' >>"$work/tree/seraf-9.9.9-x86_64-linux/seraf"
tar -czf "$work/files/seraf-9.9.9-x86_64-linux.tar.gz" -C "$work/tree" seraf-9.9.9-x86_64-linux
for format in $formats; do
    refused "$format, another program" "$([ "$format" = rpm ] && echo "files: expected" || echo "another program")" check 9.9.9 "$sde" "$out" "$format"
done

# The formula: each hash under its own address, no release candidates, nothing left to fill in.
for target in aarch64-macos x86_64-macos aarch64-linux x86_64-linux; do
    echo "$target" >"$work/files/seraf-9.9.9-$target.tar.gz"
    cp "$work/files/seraf-9.9.9-$target.tar.gz" "$work/files/seraf-9.9.9-rc.1-$target.tar.gz"
done
"$root/scripts/release-formula.sh" 9.9.9 "$work/files" "$work/seraf.rb" >/dev/null
if grep -q '@' "$work/seraf.rb"; then fail "the formula has a placeholder left"; fi
for target in macos/arm/aarch64 macos/intel/x86_64 linux/arm/aarch64 linux/intel/x86_64; do
    os="${target%%/*}" arch="${target##*/}" cpu="${target#*/}"
    hash="$(sha256sum "$work/files/seraf-9.9.9-$arch-$os.tar.gz")"
    block="$(sed -n "/^  on_$os do/,/^  end/p" "$work/seraf.rb" | sed -n "/^    on_${cpu%/*} do/,/^    end/p" | sed '1d;$d')"
    [ "$block" = "      url \"https://github.com/bahadirsahin/seraf/releases/download/v9.9.9/seraf-9.9.9-$arch-$os.tar.gz\"
      sha256 \"${hash%% *}\"" ] || fail "wrong address or hash for $arch-$os: $block"
done
refused "formula for a release candidate" "bad version" "$root/scripts/release-formula.sh" 9.9.9-rc.1 "$work/files" "$work/rc.rb"
echo "release-linux-packages-selftest: ok"
