#!/usr/bin/env bash
# Version tests: released seraf and serafd programs against the current ones (crates/seraf/tests/versions.rs).
#   version-tests.sh [--programs DIR] [-- TEST_ARGS...]
# Builds the current seraf and serafd (or takes them from DIR, which holds both), downloads the release
# archives listed in crates/seraf/tests/versions.txt for this machine's architecture, checks each
# SHA-256 BEFORE unpacking, caches them in target/version-tests/, and runs the ignored tests.
# DIR must hold seraf and serafd of this workspace's version. TEST_ARGS go to the test program, for
# example a test name. The tests run two at a time.
# Linux only: released serafd programs exist only for Linux. Run it as an ordinary user, not as root.
# On a Mac, run it in a Linux container that has Rust, with the repository mounted, for example:
#   docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp/home -v "$PWD:/work" -w /work \
#     -e CARGO_HOME=/work/target/linux-versions-cargo -e CARGO_TARGET_DIR=/work/target/linux-versions \
#     rust:latest sh -c 'mkdir -p /tmp/home && scripts/version-tests.sh'
# The container needs the `script` program (util-linux) and network access to github.com. Works with
# macOS's bash 3.2.
set -euo pipefail

fail() { echo "version-tests: $*" >&2; exit 1; }

programs=""
while [ $# -gt 0 ]; do
    case "$1" in
        --programs) [ $# -ge 2 ] || fail "--programs needs a folder"; programs="$2"; shift 2 ;;
        --) shift; break ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) fail "unknown option '$1' (usage: [--programs DIR] [-- TEST_ARGS...])" ;;
    esac
done

[ "$(uname -s)" = Linux ] || fail "this runs on Linux only: the released serafd programs are Linux programs. Run it in a Linux container, see the header of $0"
[ "$(id -u)" != 0 ] || fail "run it as an ordinary user: as root, seraf enroll needs --owner and a root-only folder"
command -v script >/dev/null || fail "the 'script' program (util-linux) is needed to give init and unseal a terminal"
command -v curl >/dev/null || fail "curl is needed"
case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) fail "unsupported architecture $(uname -m)" ;;
esac

cd "$(dirname "$0")/.."
data=crates/seraf/tests/versions.txt
[ -f "$data" ] || fail "missing $data"
cache="$PWD/target/version-tests"
mkdir -p "$cache/dl" "$cache/versions"
BASE="https://github.com/bahadirsahin/seraf/releases/download"

sha256_of() {
    if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# fetch VERSION PROGRAM SHA256: leaves cache/versions/VERSION/PROGRAM, from a checked archive.
fetch() {
    local version="$1" program="$2" want="$3"
    local name="$program-$version-$arch-linux"
    local archive="$cache/dl/$name.tar.gz" dest="$cache/versions/$version"
    if [ -x "$dest/$program" ] && [ "$(cat "$dest/.$program.sha256" 2>/dev/null || true)" = "$want" ]; then return 0; fi
    if [ ! -f "$archive" ] || [ "$(sha256_of "$archive")" != "$want" ]; then
        echo "downloading $name.tar.gz"
        rm -f "$archive" "$archive.part"
        curl --proto '=https' --tlsv1.2 -fsSL -o "$archive.part" "$BASE/v$version/$name.tar.gz"
        [ "$(sha256_of "$archive.part")" = "$want" ] || { rm -f "$archive.part"; fail "SHA-256 of $name.tar.gz does not match $data"; }
        mv "$archive.part" "$archive"
    fi
    # The archive is checked; it still goes into a new, empty folder, and only the program is taken.
    local stage
    stage="$(mktemp -d "$cache/stage.XXXXXX")"
    tar -xzf "$archive" -C "$stage" "$name/$program"
    [ -f "$stage/$name/$program" ] && [ ! -L "$stage/$name/$program" ] || { rm -rf "$stage"; fail "$name.tar.gz has no regular file $name/$program"; }
    mkdir -p "$dest"
    install -m 0755 "$stage/$name/$program" "$dest/$program"
    rm -rf "$stage"
    printf '%s' "$want" >"$dest/.$program.sha256"
}

t0="$(date +%s)"
count=0
while read -r version program file_arch sha rest; do
    case "$version" in '' | '#'*) continue ;; esac
    [ -z "$rest" ] || fail "bad line in $data: $version $program"
    [ "$file_arch" = "$arch" ] || continue
    [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || fail "bad SHA-256 for $version $program in $data"
    fetch "$version" "$program" "$sha"
    count=$((count + 1))
done <"$data"
[ "$count" -gt 0 ] || fail "$data lists nothing for $arch"
t1="$(date +%s)"

current="$cache/versions/current"
mkdir -p "$current"
if [ -n "$programs" ]; then
    for p in seraf serafd; do
        [ -f "$programs/$p" ] || fail "no $programs/$p"
        install -m 0755 "$programs/$p" "$current/$p"
    done
else
    # The development profile: its Argon2 is optimized (Cargo.toml), so unsealing is fast.
    cargo build --locked -p seraf -p serafd
    target_dir="${CARGO_TARGET_DIR:-$PWD/target}"
    for p in seraf serafd; do install -m 0755 "$target_dir/debug/$p" "$current/$p"; done
fi
# Whichever way they came, both programs must be the version of this workspace.
# shellcheck source=scripts/release-lib.sh
. scripts/release-lib.sh
want="$(workspace_version)"
for p in seraf serafd; do
    [ "$("$current/$p" --version)" = "$p $want" ] || fail "$current/$p is not version $want of this workspace"
    # Until the next release the workspace has the version of the newest one: compare the bytes as well.
    if cmp -s "$current/$p" "$cache/versions/$want/$p"; then fail "$current/$p is the released $want, not the current program"; fi
done
t2="$(date +%s)"

SERAF_VERSIONS_DIR="$cache/versions" cargo test -p seraf --test versions --locked -- --ignored --test-threads=2 "$@"
t3="$(date +%s)"
echo "version-tests: download $((t1 - t0)) s, build $((t2 - t1)) s, tests $((t3 - t2)) s"
