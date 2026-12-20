# 32. Linux packages and a Homebrew tap for `seraf`

- Status: Accepted (extends [ADR 0021](0021-release-and-supply-chain.md))
- Date: 2026-12-20

## Context

The runner CLI `seraf` is released as signed archives, and `run.sh install-cli` installs it. Many hosts are managed with `apt`, `dnf` or Homebrew, which also upgrade and remove a program cleanly. `serafd` stays a container image.

The release process has no long-lived signing key: cosign uses a short-lived certificate for each run (ADR 0021). Packages must not change that.

## Decision

### Packages

- Every release gets a `.deb` and an `.rpm` for x86_64 and for arm64, made by **nfpm**, pinned by version and SHA-256.
- The program and the texts are taken out of the finished archives, so a package holds the same program byte for byte.
- No install scripts, no dependencies, no service, no configuration.
- A release candidate has the version `X.Y.Z~rc.N`, which sorts before `X.Y.Z`.
- The packages can be rebuilt: the dates are the commit's date, and the build host is a fixed name.

### Signatures

- The packages are listed in the signed `SHA256SUMS` and get build and SBOM attestations, like the archives.
- **No GPG key, and no `apt` or `dnf` repository.** `apt` and `dnf` do not check our signatures, so users verify the file before they install it. Our texts never tell users to switch off a check of their package manager.

### Homebrew

- Our own tap, the repository `bahadirsahin/homebrew-seraf`, with one formula that installs the ready-made program. The formula holds the SHA-256 of the four archives, which Homebrew checks.
- The release makes the formula file and lists it in the signed `SHA256SUMS`, so the pull request in the tap can be compared with it. It goes into the tap through a pull request made by hand. **No token that can write to the tap is stored.**
- Release candidates do not go into the tap.

### Scripts

`release-linux-packages.sh`, `release-linux-packages-check.sh`, `release-linux-packages-selftest.sh` and `release-formula.sh` are bash, because they make or check the signed files and no such job may run compiled repository code.

## Alternatives

| Alternative | Why not |
|---|---|
| `cargo-deb` and `cargo-generate-rpm` | Two tools, and the second would have to be compiled in the release job |
| A GPG key with an `apt` and a `dnf` repository | The first long-lived secret of the release process, plus hosting. It can come later without changing the packages |
| A Homebrew cask | macOS blocks a program from a cask unless Apple has notarized it, which needs an Apple developer account |
| A workflow that pushes to the tap | Needs a stored token with write access to a second repository |

## Consequences

- One more pinned tool in the release job.
- Users do not get updates by themselves with `apt` or `dnf`; they install the next file.
- A host with both a package and an `install-cli` copy has two programs, and the one that comes first in `PATH` runs.
- The tap needs a pull request after every final release.
- Homebrew users trust the tap: `brew` checks the hashes in the formula, not our signatures. Whoever can write to the tap can change the address and the hash.
