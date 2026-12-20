#!/usr/bin/env bash
# Runs one fuzz target for a fixed time and prints a short, safe summary.
#
#   fuzz/run.sh TARGET SECONDS OUT_DIR [SEED]
#
# The logs of a scheduled job are public, and so is anything it uploads. A crash file can be a
# working attack on a running daemon, so nothing of the target's or the fuzzer's output reaches
# standard output or standard error: it all goes to files in OUT_DIR (mode 0700, outside the
# repository). Standard output gets only the fields below.
#
#   target, result, runs, seed, commit, and for a finding the SHA-256 and size of each file
#
# Exit status:
#   0  clean: the fuzzer ended normally and did more than zero runs
#   1  a finding: crash, timeout, out of memory or leak
#   2  could not run: unknown target, build failed, toolchain or cargo-fuzz missing, no runs,
#      an exit status that is not understood, or a step of this script that failed
#
# Files in OUT_DIR: build.log and run.log (everything the tools printed), artifacts/ (crash,
# timeout, oom, leak and slow-unit files; never in the corpus), tmp/ (the targets' scratch
# files). The corpus is fuzz/corpus/TARGET inside the checkout, started from the committed
# seeds in fuzz/seeds/TARGET, which are only read. The script downloads nothing.
#
# NOTHING in OUT_DIR may be published or cached: the logs contain the crashing input too.
set -euo pipefail

# A failing step of this script must look like "could not run", never like a finding (status 1),
# and a tool's own error text is not printed.
finished=0
line=0
# shellcheck disable=SC2329 # called by the trap
on_exit() {
  if [[ $finished != 1 ]]; then
    printf 'result: could not run (internal error near line %s of run.sh)\n' "$line"
    exit 2
  fi
}
trap 'line=$LINENO' ERR
trap on_exit EXIT
exec 2>/dev/null
if ((BASH_VERSINFO[0] < 4)); then
  printf 'result: could not run (bash 4 or newer is needed)\n'
  finished=1
  exit 2
fi

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(dirname "$here")

# Per-target limits, all in one place: max_len (bytes), timeout (seconds per input), dictionary.
declare -A MAX_LEN=(
  [api_enroll]=66000 [api_requests]=65536 [pki_der]=8192 [control_request]=70000
  [control_reply]=65536 [store_blob]=70000 [access_rows]=4096 [restore_input]=262144
  [ui_headers]=4096 [oidc_token]=8300 [oidc_documents]=66000
)
declare -A TIMEOUT=(
  [api_enroll]=20 [api_requests]=20 [pki_der]=20 [control_request]=20 [control_reply]=20
  [store_blob]=20 [access_rows]=20 [restore_input]=60 [ui_headers]=20
  [oidc_token]=20 [oidc_documents]=20
)
declare -A DICT=(
  [api_enroll]=api.dict [api_requests]=api.dict [pki_der]=pki.dict
  [control_request]=control.dict [control_reply]=control.dict [store_blob]=store.dict
  [ui_headers]=ui.dict [oidc_token]=oidc.dict [oidc_documents]=oidc.dict
)
RSS_LIMIT_MB=512
# AddressSanitizer keeps freed memory in a 256 MiB quarantine by default, which alone would
# bring a run close to the 512 MiB limit. Inherited options are dropped: they could move reports
# out of OUT_DIR, turn checks off or change the exit status.
export ASAN_OPTIONS="quarantine_size_mb=64"
unset LSAN_OPTIONS UBSAN_OPTIONS CARGO_TARGET_DIR

summary() { # key value
  printf '%s: %s\n' "$1" "$2"
}

# Prints the fields that are always there, then exits. Arguments: result, status [, extra...].
finish() {
  local result=$1 status=$2
  summary target "${target:-unknown}"
  summary result "$result"
  summary runs "${runs:-0}"
  summary seed "${seed:-none}"
  summary commit "${commit:-unknown}"
  shift 2
  local line
  for line in "$@"; do printf '%s\n' "$line"; done
  finished=1
  exit "$status"
}

target=${1:-}
seconds=${2:-}
out_arg=${3:-}
seed=${4:-}
runs=0
commit=$(git -C "$repo" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)

if [[ $# -lt 3 || $# -gt 4 ]]; then
  finish "could not run (usage: run.sh TARGET SECONDS OUT_DIR [SEED])" 2
fi
if [[ ! -f "$here/fuzz_targets/$target.rs" || ! $target =~ ^[a-z_]+$ ]]; then
  finish "could not run (unknown target)" 2
fi
if [[ ! $seconds =~ ^[0-9]+$ || $seconds -lt 1 || $seconds -gt 86400 ]]; then
  finish "could not run (SECONDS must be 1 to 86400)" 2
fi
if [[ -z $seed ]]; then
  seed=$(((RANDOM << 15 | RANDOM) % 2147483646 + 1))
elif [[ ! $seed =~ ^[0-9]+$ || $seed -lt 1 || $seed -gt 4294967295 ]]; then
  finish "could not run (SEED must be 1 to 4294967295)" 2
fi

# OUT_DIR: its parent must exist; it must not be inside the repository.
out_parent=$(cd "$(dirname "$out_arg")" 2>/dev/null && pwd -P) ||
  finish "could not run (the parent of OUT_DIR does not exist)" 2
out=$out_parent/$(basename "$out_arg")
if [[ -L $out ]]; then
  finish "could not run (OUT_DIR is a symbolic link)" 2
fi
case "$out/" in
  "$repo"/*) finish "could not run (OUT_DIR is inside the repository)" 2 ;;
esac
if ! install -d -m 700 "$out" || ! chmod 700 "$out"; then
  finish "could not run (OUT_DIR cannot be created or written)" 2
fi
[[ -O $out ]] || finish "could not run (OUT_DIR is not owned by this user)" 2
install -d -m 700 "$out/artifacts" "$out/tmp"
if [[ -n $(ls -A "$out/artifacts") ]]; then
  finish "could not run (OUT_DIR/artifacts is not empty: use a new OUT_DIR for each run)" 2
fi
export TMPDIR=$out/tmp

command -v cargo-fuzz >/dev/null 2>&1 || finish "could not run (cargo-fuzz is missing)" 2
export RUSTUP_AUTO_INSTALL=0
channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$here/rust-toolchain.toml")
if command -v rustup >/dev/null 2>&1 && [[ -n $channel ]]; then
  installed=$(rustup toolchain list 2>/dev/null || true)
  grep -q "^$channel" <<<"$installed" ||
    finish "could not run (toolchain $channel is missing)" 2
fi

# cargo-fuzz must run inside fuzz/, so that its rust-toolchain.toml (nightly) applies.
cd "$here"
if ! cargo fuzz build "$target" >"$out/build.log" 2>&1; then
  finish "could not run (the build failed; log: $out/build.log)" 2
fi

corpus=$here/corpus/$target
mkdir -p "$corpus" || finish "could not run (the corpus directory cannot be written)" 2
args=(
  "-seed=$seed" "-max_total_time=$seconds" "-max_len=${MAX_LEN[$target]}"
  "-rss_limit_mb=$RSS_LIMIT_MB" "-timeout=${TIMEOUT[$target]}"
  "-artifact_prefix=$out/artifacts/" -print_final_stats=1
)
if [[ -n ${DICT[$target]:-} ]]; then args+=("-dict=$here/dict/${DICT[$target]}"); fi
dirs=("$corpus")
if [[ -d $here/seeds/$target ]]; then dirs+=("$here/seeds/$target"); fi

status=0
cargo fuzz run "$target" "${dirs[@]}" -- "${args[@]}" >"$out/run.log" 2>&1 || status=$?

runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$out/run.log" | tail -n 1)
[[ $runs =~ ^[0-9]+$ ]] || runs=0

# Findings are the files libFuzzer left in artifacts/ for this run.
findings=()
result=""
shopt -s nullglob
for file in "$out"/artifacts/crash-* "$out"/artifacts/leak-*; do
  findings+=("$file")
  result=crash
done
for file in "$out"/artifacts/timeout-*; do
  findings+=("$file")
  [[ -n $result ]] || result='timeout'
done
for file in "$out"/artifacts/oom-*; do
  findings+=("$file")
  [[ -n $result ]] || result="out of memory"
done
# Inputs that took more than 10 seconds but less than the limit: counted, not a finding.
slow=("$out"/artifacts/slow-unit-*)
shopt -u nullglob

if ((${#findings[@]} > 0)); then
  extra=()
  for file in "${findings[@]}"; do
    if command -v sha256sum >/dev/null 2>&1; then
      digest=$(sha256sum <"$file" | cut -d' ' -f1)
    else
      digest=$(shasum -a 256 <"$file" | cut -d' ' -f1)
    fi
    extra+=("finding_sha256: $digest" "finding_size: $(wc -c <"$file" | tr -d ' ')")
  done
  finish "$result" 1 "${extra[@]}" "slow_inputs: ${#slow[@]}"
fi
if ((status != 0)); then
  finish "could not run (the fuzzer ended with status $status; log: $out/run.log)" 2
fi
if ((runs == 0)); then
  finish "could not run (no runs were done; log: $out/run.log)" 2
fi
finish clean 0 "slow_inputs: ${#slow[@]}"
