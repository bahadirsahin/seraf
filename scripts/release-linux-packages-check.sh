#!/usr/bin/env bash
# Check the .deb and .rpm packages of the runner CLI against the release archives (ADR 0032).
#   release-linux-packages-check.sh VERSION SOURCE_DATE_EPOCH FILES_DIR PACKAGES_DIR [deb|rpm]
# Reads the packages with the distributions' own tools, not with the tool that made them: exactly the
# expected files, owners, modes and dates; the program and the texts are byte for byte those of the
# archive; no install scripts, no dependencies. Installs nothing. Needs dpkg-deb, and rpm with rpm2cpio
# and cpio (or rpm2archive). The last argument checks one format only.
set -euo pipefail

fail() { echo "release-linux-packages-check: FAIL: $*" >&2; exit 1; }
[ $# -eq 4 ] || [ $# -eq 5 ] || fail "usage: VERSION SOURCE_DATE_EPOCH FILES_DIR PACKAGES_DIR [deb|rpm]"
version="$1" sde="$2" files="$3" packages="$4" only="${5:-all}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "bad version '$version'"
[[ "$sde" =~ ^[0-9]+$ ]] || fail "bad SOURCE_DATE_EPOCH '$sde'"
case "$only" in all | deb | rpm) ;; *) fail "bad format '$only'" ;; esac
package_version="${version/-rc./\~rc.}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

same() { [ "$2" = "$3" ] || fail "$1: expected
$2
found
$3"; }

# read_ WHAT COMMAND...: the output goes into $got. A command that fails must never look like "nothing
# found", so it ends the check. (`same x "" "$(command)"` would hide the failure.)
read_() {
    local what="$1"
    shift
    got="$("$@" 2>"$work/error")" || fail "$what: could not read it: $(cat "$work/error")"
}

# archive_of ARCHIVE_ARCH: unpack the release archive once; $from is its folder.
archive_of() {
    from="$work/archive/seraf-$version-$1-linux"
    if [ ! -d "$from" ]; then mkdir -p "$work/archive"; tar -xzf "$files/seraf-$version-$1-linux.tar.gz" -C "$work/archive"; fi
}

# contents NAME ROOT LICENSE_PATH: compare the unpacked files with the archive's.
contents() {
    cmp "$from/seraf" "$2/usr/bin/seraf" || fail "$1: another program than in the archive"
    cmp "$from/README.md" "$2/usr/share/doc/seraf/README.md" || fail "$1: another README"
    cmp "$from/LICENSE" "$2/$3" || fail "$1: another licence text"
}

hash_of() { local h; h="$(sha256sum "$1")" && echo "${h%% *}"; }

deb() { # deb PACKAGE_ARCH ARCHIVE_ARCH
    local name="seraf_${version}_$1.deb" f="$packages/seraf_${version}_$1.deb" root="$work/deb-$1" date field got from
    [ -f "$f" ] || fail "missing $name"
    archive_of "$2"
    read_ "$name, control" dpkg-deb --field "$f"
    # Only these fields: no Depends, Conflicts, Provides, Essential, Multi-Arch and so on.
    same "$name, control fields" "Package Version Section Priority Architecture Maintainer Installed-Size Homepage Description" \
        "$(sed -n 's/^\([^ :]*\):.*/\1/p' <<<"$got" | tr '\n' ' ' | sed 's/ $//')"
    for field in "Package seraf" "Version $package_version" "Architecture $1"; do
        read_ "$name, ${field%% *}" dpkg-deb --field "$f" "${field%% *}"
        same "$name, ${field%% *}" "${field#* }" "$got"
    done
    # Only these control files: no preinst, postinst, prerm, postrm, triggers or conffiles.
    mkdir "$root" "$root.control"
    dpkg-deb --control "$f" "$root.control" || fail "$name: could not unpack the control files"
    same "$name, control files" "./control ./md5sums" "$(cd "$root.control" && find . -mindepth 1 | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')"
    dpkg-deb --fsys-tarfile "$f" >"$work/deb.tar" || fail "$name: could not read the files"
    date="$(date -u -d "@$sde" '+%Y-%m-%d %H:%M:%S')"
    read_ "$name, files" env TZ=UTC LC_ALL=C tar --full-time --numeric-owner -tvf "$work/deb.tar"
    same "$name, files" "-rw-r--r-- 0/0 $date ./usr/share/doc/seraf/README.md
-rw-r--r-- 0/0 $date ./usr/share/doc/seraf/copyright
-rwxr-xr-x 0/0 $date ./usr/bin/seraf
drwxr-xr-x 0/0 $date ./usr/
drwxr-xr-x 0/0 $date ./usr/bin/
drwxr-xr-x 0/0 $date ./usr/share/
drwxr-xr-x 0/0 $date ./usr/share/doc/
drwxr-xr-x 0/0 $date ./usr/share/doc/seraf/" "$(awk '{$3 = ""; sub(/  /, " "); print}' <<<"$got" | LC_ALL=C sort)"
    # The archive holds the owner twice, as a number and as a name; dpkg goes by the name.
    read_ "$name, owner names" env LC_ALL=C tar -tvf "$work/deb.tar"
    same "$name, owner names" "root/root" "$(awk '{print $2}' <<<"$got" | LC_ALL=C sort -u)"
    dpkg-deb --extract "$f" "$root" || fail "$name: could not unpack it"
    contents "$name" "$root" usr/share/doc/seraf/copyright
    same "$name, md5sums" "usr/bin/seraf usr/share/doc/seraf/README.md usr/share/doc/seraf/copyright" \
        "$(awk '{print $2}' "$root.control/md5sums" | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')"
    (cd "$root" && md5sum --quiet --strict -c "$root.control/md5sums") || fail "$name, md5sums: a wrong checksum"
    echo "ok $name"
}

rpm_() { # rpm_ PACKAGE_ARCH
    local name="seraf-$version-1.$1.rpm" f="$packages/seraf-$version-1.$1.rpm" root="$work/rpm-$1" query got from
    [ -f "$f" ] || fail "missing $name"
    archive_of "$1"
    read_ "$name, digests" rpm -K --nosignature "$f"
    case "$got" in *": digests OK") ;; *) fail "$name, digests: $got" ;; esac
    # Version: rpm reads "~" as part of it, so the candidate sorts before the final version. Epoch: one
    # above 0 would sort before every later release.
    read_ "$name, header" rpm -qp --nosignature --qf '%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH} %{BUILDHOST} %{BUILDTIME}' "$f"
    same "$name, header" "seraf 0 $package_version 1 $1 seraf.invalid $sde" "$got"
    read_ "$name, scripts" rpm -qp --nosignature --scripts --triggers --filetriggers "$f"
    same "$name, scripts" "" "$got"
    for query in conflicts obsoletes recommends suggests supplements enhances; do
        read_ "$name, $query" rpm -qp --nosignature "--$query" "$f"
        same "$name, $query" "" "$got"
    done
    read_ "$name, requires" rpm -qp --nosignature --requires "$f"
    same "$name, requires" "" "$(sed '/^rpmlib(/d' <<<"$got")"
    read_ "$name, provides" rpm -qp --nosignature --qf '[%{PROVIDENAME} ]' "$f"
    same "$name, provides" "seraf seraf(${1/_/-}) " "${got/aarch-64/aarch64}"
    # Files: path, mode, owner, date, flags (l = licence; c would be a config file, which an upgrade may
    # keep), capabilities, SHA-256. Nothing else: no links, no ghost entries.
    read_ "$name, files" rpm -qp --nosignature --qf '[%{FILENAMES} %{FILEMODES:octal} %{FILEUSERNAME}:%{FILEGROUPNAME} %{FILEMTIMES} <%{FILEFLAGS:fflags}> <%{FILECAPS}> %{FILEDIGESTS}\n]' "$f"
    same "$name, files" "/usr/bin/seraf 100755 root:root $sde <> <(none)> $(hash_of "$from/seraf")
/usr/share/doc/seraf 40755 root:root $sde <> <(none)>
/usr/share/doc/seraf/README.md 100644 root:root $sde <> <(none)> $(hash_of "$from/README.md")
/usr/share/licenses/seraf 40755 root:root $sde <> <(none)>
/usr/share/licenses/seraf/LICENSE 100644 root:root $sde <l> <(none)> $(hash_of "$from/LICENSE")" \
        "$(awk '{sub(/ +$/, ""); print}' <<<"$got" | LC_ALL=C sort)"
    mkdir "$root"
    if command -v cpio >/dev/null 2>&1; then
        (cd "$root" && rpm2cpio "$f" | cpio -idm --quiet --no-absolute-filenames)
    else # Fedora's image has no cpio
        rpm2archive --nocompression - <"$f" | tar -xf - -C "$root"
    fi
    contents "$name" "$root" usr/share/licenses/seraf/LICENSE
    echo "ok $name"
}

# Older versions of rpm do not know every kind of script, so they could not report it.
rpm_version_ok() {
    local got
    read_ "rpm" rpm --version
    got="${got##* }"
    [ "$(printf '%s\n4.19\n' "$got" | sort -V | head -n 1)" = 4.19 ] || fail "rpm 4.19 or newer is needed, found $got"
}

packages="$(cd "$packages" && pwd)"
if [ "$only" != rpm ]; then deb amd64 x86_64; deb arm64 aarch64; fi
if [ "$only" != deb ]; then rpm_version_ok; rpm_ x86_64; rpm_ aarch64; fi
