#!/usr/bin/env bash
# Steps of .github/workflows/fuzz.yml that are easier to test as a script than inside YAML.
#
#   fuzz-ci.sh seconds                 check the seconds-per-target input (env FUZZ_SECONDS_INPUT)
#   fuzz-ci.sh matrix                  the workflow's target list equals the [[bin]] list of fuzz/Cargo.toml
#   fuzz-ci.sh toolchain               fuzz/rust-toolchain.toml and the date pinned in the workflow agree
#   fuzz-ci.sh install-nightly         download, check and install the pinned nightly toolchain
#   fuzz-ci.sh install-cargo-fuzz      download, check and install the pinned cargo-fuzz
#   fuzz-ci.sh run TARGET              run one target with fuzz/run.sh and turn its exit status into a verdict
#
# Rules this script keeps (the workflow is public, and so are its logs):
# - Nothing from OUT_DIR or fuzz/corpus is printed, uploaded or cached (there is no cache at all).
#   Only lines of run.sh's own summary that match a fixed pattern are shown.
# - Values that came from a person (the seconds input) are never echoed into a message.
# - Every download is checked against a SHA-256 that is pinned in the workflow.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
# The FUZZ_* path overrides exist for scripts/fuzz-ci-selftest.sh only; the workflow sets none.
workflow=${FUZZ_WORKFLOW:-$repo/.github/workflows/fuzz.yml}
fuzz_manifest=${FUZZ_CARGO_TOML:-$repo/fuzz/Cargo.toml}
toolchain_file=${FUZZ_TOOLCHAIN_FILE:-$repo/fuzz/rust-toolchain.toml}
run_sh=${FUZZ_RUN_SH:-$repo/fuzz/run.sh}

default_seconds=300
min_seconds=10
max_seconds=3600

fail() { # message (never put a person's input in it)
  printf '::error::%s\n' "$*"
  exit "${fail_status:-1}"
}

emit() { # key value: a step output, when running in Actions, and a line on standard output
  if [[ -n ${GITHUB_OUTPUT:-} ]]; then printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"; fi
  printf '%s=%s\n' "$1" "$2"
}

summary() { # text...
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then printf '%s\n' "$*" >>"$GITHUB_STEP_SUMMARY"; fi
}

need_runner_temp() {
  [[ -n ${RUNNER_TEMP:-} && -d $RUNNER_TEMP ]] || fail "RUNNER_TEMP is not set to an existing directory"
}

# Sets fuzz_seconds. Empty means the default; otherwise a whole number without leading zeros.
parse_seconds() {
  local value=${FUZZ_SECONDS_INPUT:-}
  if [[ -z $value ]]; then
    fuzz_seconds=$default_seconds
    return
  fi
  if [[ ! $value =~ ^[1-9][0-9]{0,3}$ ]] || ((value < min_seconds || value > max_seconds)); then
    fail "the seconds input must be a whole number from $min_seconds to $max_seconds"
  fi
  fuzz_seconds=$value
}

cmd_seconds() {
  parse_seconds
  emit seconds "$fuzz_seconds"
}

# Names of the [[bin]] targets of fuzz/Cargo.toml, one per line, sorted.
manifest_targets() {
  awk '
    /^\[\[bin\]\]/ { inbin = 1; next }
    /^\[/ { inbin = 0 }
    inbin && /^name *= *"/ { gsub(/^name *= *"|"[ \t]*$/, ""); print }
  ' "$fuzz_manifest" | sort
}

# Names in the workflow's matrix: exactly one line "target: [a, b, c]".
workflow_targets() {
  local pattern='^[[:space:]]+target: \[[a-z_, ]+\][[:space:]]*$' lines
  lines=$(grep -E "$pattern" "$workflow" || true)
  if [[ -z $lines || $lines == *$'\n'* ]]; then
    fail "fuzz.yml must have exactly one matrix line of the form 'target: [a, b, c]'"
  fi
  sed -E 's/^[[:space:]]+target: \[(.*)\][[:space:]]*$/\1/' <<<"$lines" | tr ',' '\n' | tr -d ' ' | sort
}

safe_names() { tr -c 'a-z_\n' '?'; }

cmd_matrix() {
  local listed bins dup
  # A matrix "exclude:" or "include:" would change what runs without changing the target list.
  if grep -Eq '^[[:space:]]*(exclude|include):' "$workflow"; then
    fail "fuzz.yml must not use matrix exclude or include: every target in the list runs"
  fi
  listed=$(workflow_targets)
  bins=$(manifest_targets)
  [[ -n $bins ]] || fail "no [[bin]] targets found in fuzz/Cargo.toml"
  dup=$(uniq -d <<<"$listed" | safe_names | tr '\n' ' ')
  [[ -z $dup ]] || fail "fuzz.yml lists a target twice: $dup"
  if [[ $listed != "$bins" ]]; then
    local only_workflow only_cargo
    only_workflow=$(comm -23 <(printf '%s\n' "$listed") <(printf '%s\n' "$bins") | safe_names | tr '\n' ' ')
    only_cargo=$(comm -13 <(printf '%s\n' "$listed") <(printf '%s\n' "$bins") | safe_names | tr '\n' ' ')
    fail "the target list of fuzz.yml and the [[bin]] list of fuzz/Cargo.toml differ. Only in fuzz.yml: ${only_workflow:-none}. Only in fuzz/Cargo.toml: ${only_cargo:-none}. Change fuzz.yml (matrix) to match."
  fi
  echo "the matrix lists the $(wc -l <<<"$bins" | tr -d ' ') targets of fuzz/Cargo.toml"
}

# Sets nightly_channel and nightly_date.
parse_toolchain() {
  local channel date
  channel=$(sed -n 's/^channel *= *"\(.*\)"[[:space:]]*$/\1/p' "$toolchain_file")
  if [[ ! $channel =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    fail "fuzz/rust-toolchain.toml must name one dated nightly, like nightly-2026-12-16"
  fi
  date=${FUZZ_NIGHTLY_DATE:-}
  if [[ ! $date =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    fail "FUZZ_NIGHTLY_DATE in .github/workflows/fuzz.yml must be a date like 2026-12-16"
  fi
  if [[ $channel != "nightly-$date" ]]; then
    fail "the nightly date differs: fuzz/rust-toolchain.toml says ${channel#nightly-} and .github/workflows/fuzz.yml pins $date. Change both together, and FUZZ_NIGHTLY_MANIFEST_SHA256 with them."
  fi
  nightly_channel=$channel
  nightly_date=$date
}

cmd_toolchain() {
  parse_toolchain
  emit toolchain "$nightly_channel"
}

# verify_sha256 FILE EXPECTED_HEX WHAT
verify_sha256() {
  local file=$1 expected=$2 what=$3 actual
  if [[ ! $expected =~ ^[0-9a-f]{64}$ ]]; then
    fail "the pinned SHA-256 for $what in fuzz.yml must be 64 lower-case hex digits"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum <"$file" | cut -d' ' -f1)
  else
    actual=$(shasum -a 256 <"$file" | cut -d' ' -f1)
  fi
  [[ $actual == "$expected" ]] || fail "$what does not match the SHA-256 pinned in .github/workflows/fuzz.yml"
}

fetch() { # url file
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1" || fail "download failed: $1"
}

# rustup writes the SHA-256 of the manifest it installed from, cut to 20 hex digits, to
# $RUSTUP_HOME/update-hashes/CHANNEL-HOST. Prints nothing; fails when the file is missing or differs.
check_update_hash() { # FILE EXPECTED_SHA256_HEX
  local file=$1 want=${2:0:20} got
  [[ -f $file ]] || fail "rustup left no update hash for the installed nightly, so the manifest it used cannot be checked"
  got=$(tr -d '[:space:]' <"$file")
  [[ -n $want && $got == "$want" ]] ||
    fail "the manifest rustup installed from is not the one whose SHA-256 is pinned in .github/workflows/fuzz.yml"
}

# What this proves: (1) the manifest of the pinned date, as downloaded here, has the pinned SHA-256
# (early and clear failure for a wrong pin); (2) the manifest rustup itself fetched and installed
# from has the same SHA-256: rustup records the hash of that manifest, first 20 hex digits, in
# update-hashes, and this script compares it with the pin. rustup checks the SHA-256 of every
# component against that manifest. What it does not prove: the 20 digits are 80 bits of the hash,
# and the file is rustup's own record, written on this runner; it is not a signature, and a
# compromised runner or rustup binary is out of scope. The download from static.rust-lang.org is
# https only; the manifest is not signed by anything this script checks.
cmd_install_nightly() {
  parse_toolchain
  need_runner_temp
  local dir manifest expected host
  dir=$(mktemp -d "$RUNNER_TEMP/fuzz-nightly.XXXXXX")
  manifest=$dir/channel-rust-nightly.toml
  fetch "https://static.rust-lang.org/dist/$nightly_date/channel-rust-nightly.toml" "$manifest"
  expected=${FUZZ_NIGHTLY_MANIFEST_SHA256:-}
  verify_sha256 "$manifest" "$expected" "the nightly channel manifest of $nightly_date"
  grep -qx "date = \"$nightly_date\"" "$manifest" || fail "the nightly manifest does not carry the date $nightly_date"
  rustup toolchain install "$nightly_channel" --profile minimal --no-self-update
  host=$(rustup run "$nightly_channel" rustc -vV | sed -n 's/^host: //p')
  [[ $host =~ ^[a-z0-9_-]+$ ]] || fail "could not read the host triple of the installed nightly"
  check_update_hash "${RUSTUP_HOME:-$HOME/.rustup}/update-hashes/$nightly_channel-$host" "$expected"
  echo "nightly $nightly_date: manifest checked, rustup installed from the pinned manifest"
}

cmd_install_cargo_fuzz() {
  need_runner_temp
  local version=${FUZZ_CARGO_FUZZ_VERSION:-} dir crate members
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "FUZZ_CARGO_FUZZ_VERSION must be a version like 0.13.2"
  dir=$(mktemp -d "$RUNNER_TEMP/cargo-fuzz.XXXXXX")
  crate=$dir/cargo-fuzz-$version.crate
  fetch "https://static.crates.io/crates/cargo-fuzz/cargo-fuzz-$version.crate" "$crate"
  verify_sha256 "$crate" "${FUZZ_CARGO_FUZZ_SHA256:-}" "the cargo-fuzz $version crate"
  members=$(tar -tzf "$crate")
  if grep -qv "^cargo-fuzz-$version/" <<<"$members"; then
    fail "the cargo-fuzz crate holds files outside its own folder"
  fi
  mkdir "$dir/src"
  tar -xzf "$crate" -C "$dir/src" --strip-components=1
  [[ -f $dir/src/Cargo.lock ]] || fail "the cargo-fuzz crate ships no Cargo.lock"
  (cd "$repo" && cargo install --locked --path "$dir/src")
  [[ $(cargo fuzz --version) == *"$version"* ]] || fail "the installed cargo-fuzz is not version $version"
}

valid_target() { [[ ${1:-} =~ ^[a-z_]+$ ]] || fail "not a target name"; }

# Lines of run.sh's summary that may be shown. Anything else is counted and dropped.
slow_pattern=$'(^|\n)slow_inputs: ([0-9]{1,9})(\n|$)'
shown_pattern='^(target|result|runs|seed|commit|slow_inputs|finding_sha256|finding_size): [A-Za-z0-9 ._/(),:=-]{0,200}$'

cmd_run() {
  local target=${1:-} status=0 raw line shown="" dropped=0
  valid_target "$target"
  need_runner_temp
  parse_seconds
  # stderr is dropped: run.sh keeps it empty on purpose, and nothing from it may reach the log.
  raw=$("$run_sh" "$target" "$fuzz_seconds" "$RUNNER_TEMP/fuzz-$target" 2>/dev/null) || status=$?
  while IFS= read -r line; do
    if [[ $line =~ $shown_pattern ]]; then
      shown+="$line"$'\n'
    else
      dropped=$((dropped + 1))
    fi
  done <<<"$raw"
  printf '%s' "$shown"
  if ((dropped > 0)); then echo "($dropped line(s) of run.sh output not shown)"; fi
  summary "### Fuzz $target ($fuzz_seconds s)"
  summary '```text'
  summary "${shown%$'\n'}"
  summary '```'
  if [[ $raw =~ $slow_pattern ]] && ((10#${BASH_REMATCH[2]} > 0)); then
    echo "::warning::target $target: slow inputs found (${BASH_REMATCH[2]}), repeat locally (fuzz/README.md)"
  fi
  # A clean exit status is not enough: run.sh must also say so.
  if [[ $status == 0 ]] && ! grep -qx 'result: clean' <<<"$raw"; then status=clean-not-reported; fi
  case $status in
    0) ;;
    1)
      fail_status=1 fail "target $target: FINDING. Nothing was uploaded or cached. The input stays on the runner; repeat it locally with the commit and seed above, starting from the committed seeds (fuzz/README.md); runs are time-limited, so a repeat is not exact. Report it privately (SECURITY.md)."
      ;;
    clean-not-reported)
      fail_status=2 fail "target $target: could not run (fuzz/run.sh exited 0 but did not report 'result: clean')."
      ;;
    *)
      fail_status=2 fail "target $target: could not run (fuzz/run.sh status $status). Nothing was uploaded or cached. The result line above says why."
      ;;
  esac
}

main() {
  local cmd=${1:-}
  shift || true
  case $cmd in
    seconds) cmd_seconds ;;
    matrix) cmd_matrix ;;
    toolchain) cmd_toolchain ;;
    install-nightly) cmd_install_nightly ;;
    install-cargo-fuzz) cmd_install_cargo_fuzz ;;
    run) cmd_run "$@" ;;
    *) fail_status=2 fail "usage: fuzz-ci.sh seconds|matrix|toolchain|install-nightly|install-cargo-fuzz|run TARGET" ;;
  esac
}

# Sourced by the self-test: define the functions only.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
