#!/bin/sh
# Makes one upgrade database. Usage: run.sh <tag> <generator> <output file>
#   run.sh v0.3.0 schema_6 ../releases/0.3.0.sql
# Run it from this directory; it makes a throwaway worktree of the tag, builds offline with the
# toolchain that is installed, runs the generator there and removes the worktree again.
set -eu
tag=$1
gen=$2
out=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
work=${WORK_ROOT:-${TMPDIR:-/tmp}/seraf-old-releases}/$tag
git -C "$repo" worktree add --detach "$work" "$tag"
trap 'git -C "$repo" worktree remove --force "$work"' EXIT
tests=$work/crates/seraf-store/tests
mkdir -p "$tests/gen_release_db"
cp "$here/$gen.rs" "$tests/gen_release_db.rs"
cp "$here/dump.rs" "$tests/gen_release_db/dump.rs"
(
  cd "$work"
  FIXTURE_TAG=$tag FIXTURE_OUT=$out cargo test --offline --locked -p seraf-store \
    --all-features --test gen_release_db -- --ignored
)
