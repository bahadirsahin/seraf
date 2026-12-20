# Fuzzing Seraf

Coverage-guided fuzz targets (cargo-fuzz, libFuzzer) for the code that reads bytes from outside:
the network, the control socket, the volume and backup files, and the admin UI socket. They find
panics, hangs, out-of-memory and memory errors. They run on a schedule and never block a merge.

This directory is its own Cargo workspace with its own `Cargo.lock`, so `cargo build --workspace`
in the repository root never builds it. It needs a pinned nightly Rust (`rust-toolchain.toml`)
and `cargo install --locked --version 0.13.2 cargo-fuzz`.

rustup downloads that nightly by itself as soon as `cargo` runs in this directory. Set
`RUSTUP_AUTO_INSTALL=0` to get an error instead. `just deny-fuzz` (part of `just check`) does not need
the nightly.

## What the targets cover

| Target | Entry point | Who can reach it |
|---|---|---|
| `api_enroll` | `EnrollRequest` and `RenewRequest` decoding, `EnrollmentToken::parse`, `VerifiedCsr::from_der` | anyone who can open a connection |
| `api_requests` | the variable requests, `parse_context` and `parse_name` of the runner API | an enrolled runner |
| `pki_der` | CSR, client and CA certificates, PEM, PKCS#8 PEM | the network (CSR), files and the store |
| `control_request` | `protocol::read_request`, then `write_request` | the same user on the control socket |
| `control_reply` | `read_response` and every record decoder | the client side of the socket |
| `store_blob` | value blobs, wrapped master keys, keystore and recovery rows, recovery key text, the file of a saved refusal | the volume, a backup |
| `access_rows` | the seven tables of access data and the integrity row, with a fixed test key | the volume, a backup |
| `restore_input` | `restore` on a file, then `Store::open` on the result | a backup file (ADR 0022) |
| `ui_headers` | `Cookie` and `Host` handling, session token, password hash text | the UI socket |
| `oidc_token` | a job's identity token: parsing, then the signature and claim checks with a throwaway key | anyone who can open a connection |
| `oidc_documents` | an issuer's key set (JWKS) and discovery document | the issuer's server |

Properties: no panic, no unbounded allocation from a length field, and where an encoder exists,
decode then encode gives the same bytes. A fixed test key and the cheapest KDF parameters are
used; there are no real secrets. `restore_input` works in a private temporary directory and
removes it after every run. It opens the restored file but does not unseal it, because a restored
file may name the full 128 MiB KDF cost.

Not covered: `Origin`, `Sec-Fetch-Site` and the form content type of the UI (private functions of
`seraf-web`, which `ui_headers` cannot reach without changing that crate); the MAC input encoding
is reached only through loading rows; the check of `jwks_uri` as a URL (done in `serafd`, not in
`seraf-oidc`) and the fetching of the documents over HTTP, which `oidc_documents` does not reach;
checking an RSA signature (the key sets of `oidc_token` hold only EC keys);
the form bodies of the UI (tested in-process with proptest instead); `client.toml` and the
runner-side files.

Internals that targets need are exposed by one small module per crate, compiled only with
`--cfg fuzzing` (which cargo-fuzz sets). A normal, test or release build does not contain them.

## Run one target

```sh
fuzz/run.sh TARGET SECONDS OUT_DIR [SEED]     # the one command for scheduled jobs
```

`run.sh` builds the target, runs it, and prints only a summary (target, result, runs, seed,
commit, and for a finding the SHA-256 and size of the file). Everything else goes to files in
`OUT_DIR`, which must be a new directory outside the repository (it is created with mode 0700).
**Never publish or cache anything from `OUT_DIR`:** the logs contain the crashing input too. It
also prints how many inputs were slow (over 10 seconds, but within the limit).
Exit status: 0 clean, 1 a finding (crash, timeout, out of memory, leak), 2 could not run.

By hand, from `fuzz/`:

```sh
cargo fuzz run api_enroll corpus/api_enroll seeds/api_enroll -- \
  -max_len=66000 -rss_limit_mb=512 -timeout=20 -dict=dict/api.dict
```

Limits are set per target in one place, the top of `run.sh`. Every target runs with
`-rss_limit_mb=512`; `-max_len` is the protocol's own limit (66000 for the API, 70000 for control
frames and value blobs, 262144 for a backup file). The corpus is `fuzz/corpus/TARGET`; it starts
from `fuzz/seeds/TARGET`, which is only read. Neither the corpus nor `fuzz/target`,
`fuzz/artifacts` and `fuzz/coverage` is committed.

## Repeat a run

A run is a function of the commit, the target, the seed, the starting corpus and how long it
runs. Take the first three from the summary of the run, then:

```sh
git checkout COMMIT && fuzz/run.sh TARGET SECONDS NEW_OUT_DIR SEED
```

It repeats exactly only at the start. The run ends by the clock, so the number of executions
differs; and a corpus that grew in earlier runs is a different starting point. For an exact
repeat of a finding use the crash file itself:

```sh
cargo fuzz run TARGET path/to/the/file
```

## A crash file is an attack

A crash file can be an input that takes down a running daemon, or worse. **Never post one, or
its hex or base64, in a public issue, pull request, comment or log.** Do not upload it as a
public artifact. The same goes for `run.log`, where libFuzzer prints the input and the panic
message. Report findings privately, as `SECURITY.md` says. `run.sh` writes the file to
`OUT_DIR/artifacts` and prints only its SHA-256 and size, so that a report can name it.

Once a fix is released, `cargo fuzz tmin` the file and add the bytes as a unit test next to the
parser.

## Seeds and dictionaries

`fuzz/seeds/TARGET` holds small valid inputs (under 1 MiB in total), made by a test, never by
hand. When a format changes (a control protocol version, a protobuf field), the normal test
`committed_seeds_still_decode` fails. Write them again with:

```sh
cargo test -p serafd --test fuzz_seeds -- --ignored write_fuzz_seeds
```

Seeds contain made-up values only and no private keys. `access_rows` has no seed: its input is a
stream of choices that only the fuzzer writes usefully. Dictionaries are in `fuzz/dict/`.

## Harness check

`cargo check --manifest-path fuzz/Cargo.toml` with `RUSTFLAGS="--cfg fuzzing"` on the stable
toolchain checks that the targets still compile (the libFuzzer runtime builds on stable; only
the instrumentation needs nightly).
