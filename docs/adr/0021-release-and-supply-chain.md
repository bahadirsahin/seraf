# 21. Release and supply chain

- Status: Accepted (amends [ADR 0011](0011-distribution-and-signing.md); amended by [ADR 0030](0030-who-creates-release-tags.md))
- Date: 2026-12-16

## Context

ADR 0011 says what is published and that it is signed. ADR 0013 says how a release starts, and ADR 0014 how the image is built. None of them fixes the release workflow itself: which jobs exist, which token each job holds, what is signed and attested, and how an operator checks a release before running it. These choices are hard to change after the first release, because operators copy the verification commands into their own scripts.

Since ADR 0011, the first release gained `seraf` for macOS (arm64 and x86_64) and a `run.sh` script that deploys the image and installs the CLI.

Attackers considered:
- **Someone who can tamper with downloads:** a registry, a mirror, the release download host or the network. Operators must not run anything the release workflow did not build.
- **Someone who steals the Docker Hub token.** They must not be able to publish an image that passes verification.
- **A malicious dependency or build tool.** It must not get a signing identity or a write token.
- **Someone who serves an older signed release** to an operator who asked for a newer one.
- A takeover of the maintainer's GitHub account and signing key is out of scope; the transparency log makes its use visible.

## Decision

### Trigger and approval

- Pushing a signed tag `vX.Y.Z`, or `vX.Y.Z-rc.N` for a pre-release, starts `.github/workflows/release.yml`.
- The first job stops the release unless the tag is annotated and signed by a key in `.github/allowed_signers`, the signed tag object points at `github.sha`, that commit is on `main` and passed "CI OK", the workspace version equals the tag, and `CHANGELOG.md` has a section for it. It accepts "CI OK" only from the GitHub Actions app and `ci.yml`.
- Every job checks out `github.sha`, never the tag name.
- Everything is built, scanned and packaged **before** approval, by jobs that can only read the repository. Their summary lists the image digest and `SHA256SUMS`.
- Only the `publish` job uses the `release` environment. It allows deployments only from tags matching `v*`, needs the maintainer's approval, and admins can't bypass it. The maintainer approves it once, after reading that summary. It pushes, signs and attests exactly those bytes.
- `publish` downloads artifacts from the current run only, by exact name. It fails unless the recomputed index digest and `SHA256SUMS` equal the `assemble` job outputs shown in the approval summary.
- `workflow_dispatch`, and `pull_request` (never `pull_request_target` or `workflow_run`) for changes to release files, run a **dry run**: the same builds and packaging, but no environment, no OIDC token, no push, no attestation and no release. Dry-run files are kept for one day and are never signed.
- `publish` and `github-release` run only when `github.event_name == 'push'` and the ref is `refs/tags/v*`.

### Jobs and permissions

The workflow starts with `permissions: {}`. No job uses a cache.

| Job | Permissions | Also holds |
|---|---|---|
| `meta`, `deny`, `image` (amd64, arm64), `cli-macos`, `assemble` | `contents: read` (`meta` also `checks: read` and `actions: read`, to tie "CI OK" to the `ci.yml` push run) | nothing |
| `publish` | `contents: read`, `packages: write`, `id-token: write`, `attestations: write` | `DOCKERHUB_TOKEN`, as an environment variable in the login step only; `docker logout` at the end of the job |
| `github-release` | `contents: write` | nothing |
| `verify` | `contents: read`, `attestations: read` | nothing |

Jobs with any write permission, an OIDC token or a secret run no build. They use only GitHub's own `actions/*`, `harden-runner`, and binaries pinned by SHA-256.

### Artifacts

- **Image** `serafd`, multi-arch, pushed with one digest to `docker.io/bahadirsahin/serafd` (primary) and `ghcr.io/bahadirsahin/serafd`. Tags `X.Y.Z` and `X.Y`, never `latest`; pre-releases get only `X.Y.Z-rc.N`. The per-architecture images come from the ADR 0014 builds. The workflow writes the image index itself, so its digest is known before approval.
- **`seraf`** for `x86_64-linux` and `aarch64-linux` (static musl), `aarch64-macos` and `x86_64-macos`. **`serafd`** for `x86_64-linux` and `aarch64-linux`, the same file as `/serafd` in the image. Archives are named `<program>-X.Y.Z-<arch>-<os>.tar.gz`.
- Linux binaries are built in the ADR 0014 builder with `cargo auditable`. macOS binaries are built with `cargo auditable` on one GitHub-hosted arm64 macOS runner, with x86_64 as a cross target. They are ad-hoc signed only: no Apple Developer ID and no notarization.
- A CycloneDX SBOM per archive and per image platform (`*.cdx.json`), made by trivy from the cargo-auditable data.
- `run.sh`, `SHA256SUMS` (all files above) and `SHA256SUMS.sigstore.json`.
- The release notes are the version's `CHANGELOG.md` section plus the image references with their digest.

### Signing and attestations

- Image: `cosign sign` (keyless, GitHub OIDC) of the index digest in both registries, a build provenance attestation pushed to both, and an SBOM attestation per platform.
- Files: `cosign sign-blob` of `SHA256SUMS` into a Sigstore bundle, one build provenance attestation covering every file in `SHA256SUMS`, and an SBOM attestation per archive.
- The GitHub release is created as a draft, filled, checked and then published. Published releases are immutable and carry GitHub's release attestation.
- The trusted signer is `https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/vX.Y.Z`, issuer `https://token.actions.githubusercontent.com`, trigger `push`. Verification uses the **exact** identity of the expected version, so an older release can't be swapped in. `gh attestation verify` must be given `--signer-workflow`, `--source-ref` and `--source-digest` with the release commit; cosign stays the authoritative check. Where a pattern is unavoidable, it is anchored at both ends: `^https://github\.com/bahadirsahin/seraf/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$`. This only proves the image came from this repository, not which version.

### `run.sh`

ADR 0011's rule "no `curl | sh` installer" stays. `run.sh` is not one:
- It is a release asset, rendered from `scripts/run.sh.in` with its release's version, commit, image digest and CLI archive hashes, and covered by the signed `SHA256SUMS`.
- The operator downloads it, verifies `SHA256SUMS` with `cosign verify-blob --bundle SHA256SUMS.sigstore.json`, the exact `--certificate-identity` for the version, the issuer, and `--certificate-github-workflow-trigger push`, then checks `run.sh` with `sha256sum -c`. `docs/release.md` gives the literal commands. The operator can read the script, then runs it. The documentation never pipes it into a shell.
- `run.sh deploy` verifies the image with cosign (exact identity and commit), pulls it **by digest**, checks its labels, and only then replaces the container, using the flags in `docs/container.md`.
- `run.sh install-cli` downloads the archive for the host and checks it against the hash in the script before installing it. `run.sh verify` runs both checks and changes nothing.
- Every check fails closed. There is no flag to skip verification, no `latest` and no self-update. Settings come from `SERAF_*` variables, so the verified file is never edited. These variables cannot change the image digest, signer identity, issuer, trigger or CLI hashes, and they are validated and quoted before they reach `docker run`.

### Release preparation

- `just release-prep` stays as ADR 0013 describes it: it checks for a clean tree and a green "CI OK" on `main`, then runs `release-plz update` on a `release/vX.Y.Z` branch. That bumps the workspace version, refreshes `Cargo.lock` and updates `CHANGELOG.md` with release-plz's built-in git-cliff support, from the Conventional Commits on `main`. The branch goes through the normal pull request flow.
- `just release-tag` checks the branch, the version, the changelog, "CI OK" and the signing setup. It prints the exact `git tag -s` and `git push` commands and runs them only after the maintainer types the version, or at once with `--tag` and `--commit` (ADR 0030).

### Reproducibility

Linux builds keep ADR 0014's inputs: pinned BuildKit and builder, `SOURCE_DATE_EPOCH` from the tag commit, offline compile, no cache. Archives have sorted names, fixed times and owners, and use `gzip -n`. `just reproduce X.Y.Z` rebuilds the release and compares it (see the amendment of 2026-12-19); it is best effort in 0.x. macOS binaries are not promised to be reproducible.

## Consequences

- One approval per release, given after the builds passed and the digests are known.
- The only long-lived secret is the Docker Hub token, created and stored by the maintainer (`docs/release.md`): Read & Write, no Delete, one-year expiry, `release` environment only. If it leaks, an attacker can push unsigned images or delete signatures on Docker Hub, but can't publish an image that verifies. `X.Y.Z` tags are immutable there.
- The Docker Hub token shares the `publish` job with the signing identity. Separating them would need signatures copied between registries; that is not done in 0.x.
- GitHub artifact attestations reach SLSA Build Level 2. Level 3 needs the build in a reusable workflow; that is later work.
- Operators need cosign. `gh attestation verify` also works but needs a GitHub login, so cosign is the documented path for every CI platform.
- macOS users who download with a browser must remove the quarantine attribute after verifying. Rust demoted `x86_64-apple-darwin` to Tier 2 and GitHub is retiring Intel macOS runners, so x86_64 macOS is a cross target and may be dropped later.
- Users of the `X.Y` tag get no downgrade protection. They must pin a digest or verify the exact version's identity.
- A broken release is never re-tagged or edited. The fix is the next patch version.
- New tools: cosign and ORAS (official binaries pinned by SHA-256), GitHub's artifact and attestation actions, and a macOS runner. trivy, cargo-auditable and BuildKit get new uses. release-plz stays on the maintainer's machine (ADR 0013).
- A dry run cannot test signing or publishing, so `v0.1.0` is preceded by `v0.1.0-rc.1`.

## Amendments

### Amendment 2026-12-17: hardened runtime and the macOS CI job

- The macOS binaries are still ad-hoc signed and not notarized, but now with the hardened runtime: `codesign --force --sign - --options runtime --timestamp=none`. `scripts/release-macos.sh` then reads `codesign -d --verbose=2` and fails unless its `flags=` field contains `runtime`. Notarization would need a paid Developer ID and long-lived secrets, which this ADR rejected; revisit it with the Homebrew tap.
- `ci.yml` gains the job `Test (macos-26)` (clippy and tests for `-p seraf` on the pinned `macos-26` label, never `macos-latest`), and `Root-only tests` also runs on `macos-26`. Both are part of "CI OK" (`ci-ok.needs`), so a release cannot be cut from a commit whose macOS CLI tests failed. `harden-runner` supports Linux only and is skipped there.

### Amendment 2026-12-19: daily watch of the published releases

- `scripts/release-watch.sh` (`just release-watch`, run daily by `.github/workflows/release-watch.yml` with `contents: read` and `actions: read` only) checks that the published releases are still what was signed. It reads only. It checks the tags and releases (and `CHANGELOG.md` as the list of releases that must exist), the SSH tag signatures against `.github/allowed_signers` of `main`, `SHA256SUMS` and every asset, the signing run and its `release` approval, the exact set of tags in Docker Hub and GHCR, and `cosign verify` of each image. A check that fails or cannot be carried out fails the job. The one exception is a check skipped while a release is being published (see the limits below). The failed job and GitHub's email are the only alert. `docs/release.md`, section 15, has the details.
- This covers the stolen Docker Hub token case above (unsigned pushes, deleted signatures, a moved `X.Y`). It does not search the transparency log, so it cannot notice a signature made with the release identity over a file that no release lists. A full search is too large, and the log cannot be searched by our identity. That stays open.
- Other limits: a skipped check (a release is being published) ends green with a notice. A workflow that never starts fails nothing: GitHub disables schedules after 60 days without activity, and an account takeover could disable it, so the maintainer also runs `just release-watch` from time to time. Run approvals can be checked only while GitHub keeps the run. A release's title and notes are not checked. Only `run.sh`, `SHA256SUMS` and its bundle are downloaded; other files are compared through the digest GitHub reports. Only image signatures are checked in the registries, not provenance attestations.

### Amendment 2026-12-19: reproduction check and macOS inputs

- `just reproduce VERSION [--arch amd64|arm64|both] [--with-macos]` (`scripts/reproduce.sh`) verifies the tag signature with `.github/allowed_signers` from the current checkout, `SHA256SUMS` with the exact identity, and `run.sh` and the archives against it. It reads the image index digest from `run.sh` by parsing, fetches the index from the registry by digest, rebuilds and prints a table. Exit 0 means every compared item matches, 1 a difference, 2 that something could not be checked. Items that are not compared (SBOMs, signatures, attestations, the macOS archives) are listed and never count as a match. `docs/release.md`, section 16, has the details.
- Scope in 0.x: Linux image digests and binaries must match. The Linux archives are compared as bytes on Linux and as members elsewhere. macOS is best effort.
- macOS inputs: `scripts/release-macos.sh` also sets `CFLAGS` with `-ffile-prefix-map` for the checkout and the cargo home, because `--remap-path-prefix` does not reach C code, and signs with `--identifier seraf`. The release job selects a fixed Xcode with `DEVELOPER_DIR` and records its version in the job summary.
- CI: `scheduled.yml` builds `main` twice per architecture each week and fails on a difference. The workflow `reproduce.yml` (run by hand, from `main`, read-only, no secrets) reproduces a release on native runners. Neither is part of "CI OK".
- Hardening of the check: only an SSH signature passes (the gpg programs are disabled and the tag object must carry an SSH block; `release-meta.sh` uses the same check), the tagged commit must be on `main`, archive members are checked by type, every published file must match `SHA256SUMS`, the published index and `run.sh` are rebuilt from the published parts and compared, and the script deletes only a work directory that holds its own marker file.
- v0.4.1 for `linux/amd64` and `linux/arm64` was rebuilt on GitHub's runners on 2026-12-20, and the platform manifests and both binaries matched. The macOS programs have not been compared yet, and no claim is made that every build is reproducible.
