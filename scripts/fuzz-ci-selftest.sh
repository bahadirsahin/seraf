#!/usr/bin/env bash
# Self-test of scripts/fuzz-ci.sh with a fake fuzz/run.sh. No network, no fuzzing, no toolchain.
# Run by .github/workflows/fuzz.yml on pull requests.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
script=${FUZZ_CI_SCRIPT:-$here/fuzz-ci.sh}
repo=$(dirname "$here")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
cases=0

ok() { cases=$((cases + 1)); }
bad() {
  cases=$((cases + 1))
  failures=$((failures + 1))
  printf 'FAIL: %s\n' "$1"
}

# run_case NAME EXPECTED_STATUS ENV... -- ARGS...: output goes to $tmp/out
run_case() {
  local name=$1 want=$2 got
  shift 2
  local envs=()
  while [[ $1 != -- ]]; do
    envs+=("$1")
    shift
  done
  shift
  env "${envs[@]}" bash "$script" "$@" >"$tmp/out" 2>&1
  got=$?
  if [[ $got == "$want" ]]; then ok; else bad "$name: status $got, wanted $want"; fi
}

expect_out() { # NAME TEXT: $tmp/out contains TEXT
  if grep -qF -- "$2" "$tmp/out"; then ok; else bad "$1: output lacks '$2'"; fi
}
expect_not_out() { # NAME TEXT
  if grep -qF -- "$2" "$tmp/out"; then bad "$1: output holds '$2'"; else ok; fi
}

# --- seconds -----------------------------------------------------------------------------------
run_case "seconds default" 0 FUZZ_SECONDS_INPUT= -- seconds
expect_out "seconds default" "seconds=300"
for v in 10 300 3600 1234; do
  run_case "seconds $v" 0 FUZZ_SECONDS_INPUT=$v -- seconds
  expect_out "seconds $v" "seconds=$v"
done
# shellcheck disable=SC2016 # the dollar signs are meant literally
for v in 0 9 3601 99999 007 05 0100 08 -5 1e3 abc "30 " " 30" "3.5" "0x20" "$(printf '30\nX')" "$(printf '30\n')x" '300; id' '$(id)'; do
  run_case "seconds bad [$v]" 1 "FUZZ_SECONDS_INPUT=$v" -- seconds
  expect_out "seconds bad" "whole number"
done
run_case "seconds not echoed" 1 'FUZZ_SECONDS_INPUT=::error::pwn' -- seconds
expect_not_out "seconds not echoed" "pwn"

# --- matrix ------------------------------------------------------------------------------------
cat >"$tmp/Cargo.toml" <<'E'
[package]
name = "x"
[[bin]]
name = "aa"
path = "a.rs"
[[bin]]
name = "bb_c"
path = "b.rs"
[profile.release]
name = "not_a_bin"
E
write_wf() { printf 'jobs:\n  f:\n    strategy:\n      matrix:\n%s\n' "$1" >"$tmp/wf.yml"; }
matrix_env=(FUZZ_WORKFLOW="$tmp/wf.yml" FUZZ_CARGO_TOML="$tmp/Cargo.toml")
write_wf "        target: [aa, bb_c]"
run_case "matrix equal" 0 "${matrix_env[@]}" -- matrix
write_wf "        target: [bb_c, aa]"
run_case "matrix order does not matter" 0 "${matrix_env[@]}" -- matrix
write_wf "        target: [aa, bb_c, extra]"
run_case "matrix extra in workflow" 1 "${matrix_env[@]}" -- matrix
expect_out "matrix extra" "Only in fuzz.yml: extra"
write_wf "        target: [aa]"
run_case "matrix missing in workflow" 1 "${matrix_env[@]}" -- matrix
expect_out "matrix missing" "Only in fuzz/Cargo.toml: bb_c"
write_wf "        target: [aa, aa, bb_c]"
run_case "matrix duplicate" 1 "${matrix_env[@]}" -- matrix
expect_out "matrix duplicate" "twice"
write_wf "        target: [aa, bb_c]
        exclude:
          - target: aa"
run_case "matrix exclude" 1 "${matrix_env[@]}" -- matrix
expect_out "matrix exclude" "exclude or include"
write_wf "        target: [aa, bb_c]
        include:
          - target: zz"
run_case "matrix include" 1 "${matrix_env[@]}" -- matrix
write_wf "        target: [aa, bb_c]
        # include: only a comment"
run_case "matrix comment ok" 0 "${matrix_env[@]}" -- matrix
write_wf "        other: 1"
run_case "matrix no line" 1 "${matrix_env[@]}" -- matrix
write_wf "        target: [aa]
        target: [bb_c]"
run_case "matrix two lines" 1 "${matrix_env[@]}" -- matrix
: >"$tmp/Empty.toml"
write_wf "        target: [aa, bb_c]"
run_case "matrix no bins" 1 FUZZ_WORKFLOW="$tmp/wf.yml" FUZZ_CARGO_TOML="$tmp/Empty.toml" -- matrix
# the real files agree
if [[ -f $repo/.github/workflows/fuzz.yml && -f $repo/fuzz/Cargo.toml ]]; then
  run_case "matrix real files" 0 -- matrix
fi

# --- toolchain ---------------------------------------------------------------------------------
tc() { printf '[toolchain]\nchannel = "%s"\nprofile = "minimal"\n' "$1" >"$tmp/tc.toml"; }
tc nightly-2026-12-16
run_case "toolchain equal" 0 FUZZ_TOOLCHAIN_FILE="$tmp/tc.toml" FUZZ_NIGHTLY_DATE=2026-12-16 -- toolchain
expect_out "toolchain equal" "toolchain=nightly-2026-12-16"
run_case "toolchain date differs" 1 FUZZ_TOOLCHAIN_FILE="$tmp/tc.toml" FUZZ_NIGHTLY_DATE=2026-12-17 -- toolchain
expect_out "toolchain differs" "fuzz/rust-toolchain.toml says 2026-12-16"
expect_out "toolchain differs" ".github/workflows/fuzz.yml pins 2026-12-17"
for c in nightly stable nightly-2026-12-1 "nightly-2026-12-16x" "1.85"; do
  tc "$c"
  run_case "toolchain bad channel $c" 1 FUZZ_TOOLCHAIN_FILE="$tmp/tc.toml" FUZZ_NIGHTLY_DATE=2026-12-16 -- toolchain
done
tc nightly-2026-12-16
run_case "toolchain bad pinned date" 1 FUZZ_TOOLCHAIN_FILE="$tmp/tc.toml" FUZZ_NIGHTLY_DATE=latest -- toolchain
run_case "toolchain no pinned date" 1 FUZZ_TOOLCHAIN_FILE="$tmp/tc.toml" FUZZ_NIGHTLY_DATE= -- toolchain
if [[ -f $repo/.github/workflows/fuzz.yml && -f $repo/fuzz/rust-toolchain.toml ]]; then
  pinned=$(sed -n 's/^  FUZZ_NIGHTLY_DATE: "\(.*\)"$/\1/p' "$repo/.github/workflows/fuzz.yml")
  run_case "toolchain real files" 0 FUZZ_NIGHTLY_DATE="$pinned" -- toolchain
fi

# --- checksum and manifest helpers (sourced) ----------------------------------------------------
# shellcheck source=/dev/null
source "$script"
set +e
printf 'hello\n' >"$tmp/blob"
good=5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
sha_case() { # NAME WANT EXPECTED
  (verify_sha256 "$tmp/blob" "$3" "the test file") >"$tmp/out" 2>&1
  local got=$?
  if [[ $got == "$2" ]]; then ok; else bad "sha $1: status $got, wanted $2"; fi
  if [[ $2 == 1 && $1 != mismatch ]]; then expect_out "sha $1" "64 lower-case hex"; fi
}
sha_case "match" 0 "$good"
sha_case "mismatch" 1 "0000000000000000000000000000000000000000000000000000000000000000"
sha_case "uppercase" 1 "${good^^}"
sha_case "short" 1 "${good:0:63}"
sha_case "empty" 1 ""
pin=5f61c552c54b00b0576dd52fae2315e879bcc5e71a7a2d4a9d9b74d0a3486829
hash_case() { # NAME WANT FILE_CONTENT(or MISSING) PIN
  rm -f "$tmp/uh"
  if [[ $3 != MISSING ]]; then printf '%s' "$3" >"$tmp/uh"; fi
  (check_update_hash "$tmp/uh" "$4") >"$tmp/out" 2>&1
  local got=$?
  if [[ $got == "$2" ]]; then ok; else bad "update hash $1: status $got, wanted $2"; fi
}
hash_case "match" 0 "5f61c552c54b00b0576d" "$pin"
hash_case "match with newline" 0 "$(printf '5f61c552c54b00b0576d\n')" "$pin"
hash_case "missing" 1 MISSING "$pin"
expect_out "update hash missing" "left no update hash"
# install-nightly itself needs rustup and the network: at least check that it makes this check.
# shellcheck disable=SC2016 # literal text of the script
if grep -q 'check_update_hash "${RUSTUP_HOME:-$HOME/.rustup}/update-hashes/' "$script"; then ok; else bad "install-nightly does not check the update hash"; fi
hash_case "differs" 1 "5f61c552c54b00b0576e" "$pin"
hash_case "empty file" 1 "" "$pin"
hash_case "empty pin" 1 "" ""
hash_case "shorter than 20" 1 "5f61c552c54b00b0576" "$pin"
hash_case "longer than 20" 1 "$pin" "$pin"

# --- the workflow keeps no cache and uploads nothing -----------------------------------------------
if [[ -f $repo/.github/workflows/fuzz.yml ]]; then
  if grep -Eq '^[[:space:]]*(-[[:space:]]*)?uses: *actions/(cache|upload-artifact)' "$repo/.github/workflows/fuzz.yml"; then
    bad "fuzz.yml uses a cache or upload action"
  else ok; fi
fi

# --- run: exit codes, filtering, nothing from OUT_DIR ---------------------------------------------
cat >"$tmp/run.sh" <<'E'
#!/usr/bin/env bash
# fake fuzz/run.sh: $1 target, $2 seconds, $3 out dir; behaviour from FAKE_STATUS
mkdir -p "$3"
echo "SECRETBYTES-IN-LOG" >"$3/run.log"
echo "SECRETBYTES-ON-STDERR" >&2
if [[ -n ${FAKE_NORESULT:-} ]]; then
  printf 'target: %s\nruns: 10\n' "$1"
else
  printf 'target: %s\nresult: %s\nruns: 10\nseed: 5\ncommit: abc\n' "$1" "${FAKE_RESULT:-clean}"
fi
printf 'slow_inputs: %s\n' "${FAKE_SLOW:-0}"
if [[ -n ${FAKE_JUNK:-} ]]; then
  printf '::error::injected\nthread panicked: SECRETBYTES-IN-STDOUT\nresult: bad`tick\n'
fi
echo "seconds_seen: $2" >"$3/seconds"
exit "${FAKE_STATUS:-0}"
E
chmod +x "$tmp/run.sh"
mkdir -p "$tmp/rt"
run_env=(FUZZ_RUN_SH="$tmp/run.sh" RUNNER_TEMP="$tmp/rt" GITHUB_STEP_SUMMARY="$tmp/runsum" FUZZ_SECONDS_INPUT=)
: >"$tmp/runsum"
run_case "run clean" 0 "${run_env[@]}" FAKE_STATUS=0 -- run api_enroll
expect_out "run clean" "result: clean"
expect_not_out "run clean" "SECRETBYTES"
if grep -q 'seconds_seen: 300' "$tmp/rt/fuzz-api_enroll/seconds"; then ok; else bad "run passes 300 s and OUT_DIR under RUNNER_TEMP"; fi
run_case "run clean without result line" 2 "${run_env[@]}" FAKE_STATUS=0 FAKE_NORESULT=1 -- run api_enroll
expect_out "run no result" "did not report 'result: clean'"
run_case "run clean with other result" 2 "${run_env[@]}" FAKE_STATUS=0 FAKE_RESULT=crash -- run api_enroll
run_case "run no slow warning" 0 "${run_env[@]}" FAKE_SLOW=0 -- run api_enroll
expect_not_out "run no slow" "slow inputs found"
run_case "run slow warning" 0 "${run_env[@]}" FAKE_SLOW=3 -- run api_enroll
expect_out "run slow" "::warning::target api_enroll: slow inputs found (3), repeat locally"
run_case "run slow warning on finding" 1 "${run_env[@]}" FAKE_SLOW=2 FAKE_STATUS=1 FAKE_RESULT=crash -- run api_enroll
expect_out "run slow finding" "slow inputs found (2)"
run_case "run finding" 1 "${run_env[@]}" FAKE_STATUS=1 FAKE_RESULT=crash -- run api_enroll
expect_out "run finding" "target api_enroll: FINDING"
expect_out "run finding" "starting from the committed seeds"
expect_out "run finding" "not exact"
expect_not_out "run finding" "SECRETBYTES"
run_case "run could not run" 2 "${run_env[@]}" FAKE_STATUS=2 -- run pki_der
expect_out "run could not run" "target pki_der: could not run"
expect_not_out "run could not run" "FINDING"
run_case "run odd status" 2 "${run_env[@]}" FAKE_STATUS=139 -- run pki_der
expect_out "run odd status" "status 139"
run_case "run junk filtered" 1 "${run_env[@]}" FAKE_STATUS=1 FAKE_JUNK=1 -- run pki_der
expect_not_out "run junk" "SECRETBYTES"
expect_not_out "run junk" "::error::injected"
expect_out "run junk" "not shown"
if grep -q "SECRETBYTES" "$tmp/runsum"; then bad "summary holds run.sh junk"; else ok; fi
run_case "run seconds passed" 0 "${run_env[@]}" FUZZ_SECONDS_INPUT=45 -- run pki_der
if grep -q 'seconds_seen: 45' "$tmp/rt/fuzz-pki_der/seconds"; then ok; else bad "run passes the validated seconds"; fi
run_case "run bad seconds" 1 "${run_env[@]}" FUZZ_SECONDS_INPUT=5 -- run pki_der
run_case "run bad target" 1 "${run_env[@]}" -- run "../x"
run_case "run no target" 1 "${run_env[@]}" -- run
run_case "run no RUNNER_TEMP" 1 FUZZ_RUN_SH="$tmp/run.sh" RUNNER_TEMP= -- run pki_der

printf '%s cases, %s failed\n' "$cases" "$failures"
((failures == 0))
