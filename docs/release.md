# Releases

This page has two parts. Part 1 is for operators: how to check a release and install it. Part 2 is for maintainers: how to cut a release. The design is in [ADR 0021](adr/0021-release-and-supply-chain.md) (it amends [ADR 0011](adr/0011-distribution-and-signing.md)).

In the examples, replace `X.Y.Z` with the version you want (for a pre-release, `X.Y.Z-rc.N`). The commands work the same in any CI system or on a workstation.

# Part 1. For operators

## 1. What a release contains

A release has one image and a set of files on the GitHub release page.

**Image:** `docker.io/bahadirsahin/serafd` (primary) and `ghcr.io/bahadirsahin/serafd`. Both hold the same multi-arch image (amd64, arm64) with the same digest. Tags are `X.Y.Z` and `X.Y`. A pre-release only gets `X.Y.Z-rc.N`. There is no `latest` tag.

**Files:**

| File | What it is |
|---|---|
| `seraf-X.Y.Z-x86_64-linux.tar.gz`, `seraf-X.Y.Z-aarch64-linux.tar.gz` | The `seraf` CLI for Linux (static) |
| `seraf-X.Y.Z-aarch64-macos.tar.gz`, `seraf-X.Y.Z-x86_64-macos.tar.gz` | The `seraf` CLI for macOS |
| `serafd-X.Y.Z-x86_64-linux.tar.gz`, `serafd-X.Y.Z-aarch64-linux.tar.gz` | The server binary (the same file as `/serafd` in the image) |
| `<archive name>.cdx.json` | One CycloneDX SBOM for each archive above |
| `serafd-X.Y.Z-image-amd64.cdx.json`, `serafd-X.Y.Z-image-arm64.cdx.json` | One SBOM for each image platform. The SBOMs list components only (no vulnerability data). They are not reproducible: each one carries a timestamp and a random serial number, so two runs give different files |
| `run.sh` | Script to verify and deploy the image and install the CLI |
| `SHA256SUMS` | SHA-256 of every file above |
| `SHA256SUMS.sigstore.json` | The Sigstore signature bundle for `SHA256SUMS` |

Each archive holds one directory `<program>-X.Y.Z-<arch>-<os>/` with the binary and `LICENSE`. The `seraf` archives also hold `README.md`.

The release notes list the image references with their digest.

## 2. Install cosign

You need cosign 3 or newer. Download it from the [cosign releases](https://github.com/sigstore/cosign/releases) and check its SHA-256 against the checksum file of that release. Do not install it with a script you did not read.

## 3. Verify `SHA256SUMS`

Everything else is checked against `SHA256SUMS`, so check it first. Download `SHA256SUMS`, `SHA256SUMS.sigstore.json` and `run.sh` from the release page of the version you want. Then run:

```bash
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push
```

It must print `Verified OK`. The identity names the exact version, so an older signed release cannot be swapped in. If it fails, stop and do not use any file of the release.

Now check the files you downloaded. This checks only the lines for those files:

```bash
grep ' run.sh$' SHA256SUMS | sha256sum -c -
grep ' seraf-X.Y.Z-x86_64-linux.tar.gz$' SHA256SUMS | sha256sum -c -
```

On macOS, use `shasum -a 256 -c -` instead of `sha256sum -c -`.

## 4. Use `run.sh`

`run.sh` is not an installer you pipe into a shell. Download it, verify it as in section 3, read it, then run it. It is rendered for one release: the version, commit, image digest and CLI archive hashes are fixed inside it.

```bash
bash run.sh verify
bash run.sh deploy --server-name ci.example.org
bash run.sh install-cli --dest /usr/local/bin
```

`install-cli` writes to `/usr/local/bin` by default, which usually needs root. Run it with `sudo`, or give `--dest` (or `SERAF_DEST`) a directory you own, such as `$HOME/.local/bin`, which must exist; it needs nothing else from root.

| Command | What it does |
|---|---|
| `verify` | Checks the image signature (cosign), pulls the image by digest, checks its labels, downloads all four `seraf` archives and checks their hashes. Changes nothing on the host except the pulled image. |
| `deploy [--server-name NAME]... [--ui [--ui-user USER]...]` | Does the checks of `verify` for the image, then replaces the container with the flags from [container](container.md). The old container keeps running if a check fails. Needs at least one server name (see below). Then run `docker exec -it serafd /serafd unseal`. `--ui` also serves the admin UI on a Unix socket (Linux host; sets up the host, see [container](container.md#admin-ui-socket)). `--ui-user USER` names a host account that may open it (repeatable; default: the account running the script). |
| `install-cli [--dest DIR]` | Downloads the `seraf` archive for this host, checks its SHA-256 against the baked value, installs `seraf` and checks `seraf --version`. |
| `version` | Prints the version, commit and image digest of this script. |

It needs `docker` (for `verify` and `deploy`), `curl`, and cosign 3 or newer. There is no flag to skip a check.

Settings are optional environment variables. They cannot change the image digest, the signer, the issuer or the hashes.

| Variable | Default | Meaning |
|---|---|---|
| `SERAF_REGISTRY` | `docker.io` | `docker.io` or `ghcr.io` |
| `SERAF_CONTAINER_NAME` | `serafd` | Container name |
| `SERAF_VOLUME` | `serafd-data` | Volume for `/data` |
| `SERAF_PORT` | `8443` | Host port |
| `SERAF_BIND` | all addresses | IPv4 address to publish on, for example `127.0.0.1` |
| `SERAF_SERVER_NAMES` | none | Comma-separated server names for `deploy`; merged with `--server-name NAME` (repeatable, also `--server-name=NAME`), duplicates dropped |
| `SERAF_UI` | `0` | `1` is the same as `--ui` for `deploy` |
| `SERAF_UI_USERS` | none | Comma-separated host accounts for `deploy --ui`; merged with `--ui-user USER` |
| `SERAF_DEST` | `/usr/local/bin` | Install directory for `install-cli` (same as `--dest`) |

Example: `SERAF_REGISTRY=ghcr.io SERAF_BIND=127.0.0.1 SERAF_SERVER_NAMES=ci.example.org,10.0.0.7 bash run.sh deploy`.

`deploy` refuses to start without a server name. Runners check the server certificate against the name they connect to, so list every DNS name and IP address your runners use. Each name must be a DNS name (letters, digits and `-`, labels of at most 63 characters, no wildcard, no trailing dot) or an IPv4/IPv6 address (no brackets, no zone id); anything else is refused before anything changes. They are passed to `serafd serve --server-name NAME`.

### Upgrading and rolling back

A new image can migrate the database when it opens it, and migrations only go forward: an older image cannot open a database that a newer one has migrated. So take a backup first, while the old container still runs (see [operations.md](operations.md), section 9):

```sh
umask 077
docker exec serafd /serafd backup > seraf-before-upgrade.db
bash run.sh deploy --server-name ci.example.org
docker exec -it serafd /serafd unseal
```

Keep that file until you are sure about the new version. Check `docker exec serafd /serafd status` and the log after the upgrade.

To roll back, restore the backup into a new volume with the **old** image (the restore does not migrate, so the older image reads it), then start the old image on that volume:

```sh
docker volume create serafd-data-rollback
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --ulimit core=0 \
  -v serafd-data-rollback:/data "$OLD_IMAGE" restore < seraf-before-upgrade.db
SERAF_VOLUME=serafd-data-rollback bash old-run.sh deploy --server-name ci.example.org
```

Set `SERAF_VOLUME=serafd-data-rollback` on every later `deploy` as well (or move the data back to `serafd-data`): without it `run.sh` uses `serafd-data` and starts an empty server there.

`$OLD_IMAGE` is the old image by digest, and `old-run.sh` is the `run.sh` of the old release. Unseal with the passphrase valid when the backup was taken, then review and accept the access data as the restore asks (operations.md, section 9). Anything changed after the backup is lost: tokens, identities, rules, UI users and variables. The newer volume stays untouched until you remove it.

## 5. Verify the image yourself

`run.sh` does this for you. To do it by hand, use the image digest from the release notes (or from `bash run.sh version`):

```bash
cosign verify docker.io/bahadirsahin/serafd@sha256:<digest> \
  --certificate-identity https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push
```

Use the digest, never a tag, when you pull and run.

An anchored regular expression for the identity is also possible, but it only proves that the image came from this repository, not which version. A user of the `X.Y` tag therefore gets no protection against an older release. Pin a digest, or verify the exact version's identity.

## 6. Optional: GitHub attestations

The workflow also publishes build provenance and SBOM attestations: the image provenance for both registries, the per-platform image SBOMs under both the Docker Hub and the GHCR name, and one SBOM per archive. If you use the GitHub CLI (it needs a GitHub login), you can check them. Always pass the signer workflow, the tag and the release commit:

```bash
gh attestation verify run.sh \
  --repo bahadirsahin/seraf \
  --signer-workflow bahadirsahin/seraf/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z \
  --source-digest <release commit, 40 hex characters>
```

For the image, use `oci://docker.io/bahadirsahin/serafd@sha256:<digest>` instead of `run.sh`. cosign stays the main check, because it needs no GitHub login.

## 7. macOS: one-time Gatekeeper step

The macOS binaries are ad-hoc signed. They are not notarized by Apple. If you downloaded the archive with a browser, macOS marks the binary as quarantined. After you verified the archive (section 3), remove the mark once:

```bash
tar -xzf seraf-X.Y.Z-aarch64-macos.tar.gz
xattr -d com.apple.quarantine ./seraf-X.Y.Z-aarch64-macos/seraf
```

`run.sh install-cli` downloads with `curl`, which does not set the mark.

The signature is ad-hoc and uses the hardened runtime (`codesign --options runtime`). The release build checks the `flags=` field of `codesign -d --verbose=2` and fails without `runtime`. To look at it yourself (it shows `flags=0x10002(adhoc,runtime)`):

```bash
codesign -d --verbose=2 ./seraf-X.Y.Z-aarch64-macos/seraf 2>&1 | grep -o 'flags=[^ ]*'
```

The line shows `adhoc,runtime`. An ad-hoc signature proves nothing about who built the file; verify the archive as in section 3.

# Part 2. For maintainers

## 8. One-time setup

These settings are already in place for this repository. The list records what they are, so you can check them or set them up again.

1. **GitHub `release` environment** (Settings, Environments, `release`):
   - environment secret `DOCKERHUB_TOKEN`: a Docker Hub personal access token with **Read & Write** permissions (not Delete), expiring after 1 year;
   - environment variable `DOCKERHUB_USERNAME` = `bahadirsahin`;
   - deployment branches and tags: only tags matching `v*`;
   - required reviewers: on. **Every tag run waits for you:** approve the `publish` job's `release` deployment in the Actions UI (step 4 below). Nothing is pushed, signed or released before that.
2. **Immutable releases** are on, so a published release can no longer change.
3. Keep a calendar reminder to rotate the Docker Hub token before it expires (see section 13).
4. **`.github/allowed_signers`** is on `main`. It holds the maintainer's SSH signing public key. The workflow refuses a tag if the file is missing or empty, or the tag is not signed by a key in it. Set up Git for SSH signing:

   ```bash
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/id_ed25519.pub
   ```

5. **Local tools.** Install `release-plz` 0.5.0 exactly (`cargo install --locked release-plz@0.5.0`; `just release-prep` checks the version; also needs `git`, `gh` logged in, and `cargo`) and cosign. `release-plz.toml` keeps it local: it writes the root `CHANGELOG.md` and publishes nothing. Every crate writes into that changelog, and `scripts/release-changelog.sh` merges the per-crate sections into one. Changes outside the crates (`docker/`, `scripts/`, `.github/`) are not picked up: add their entries by hand in the release pull request.
6. **GHCR package.** GHCR packages start private. After the first release, make the package public and re-run the `verify` job.

## 9. Cutting a release

| Step | Command or action |
|---|---|
| 1. Prepare | `just release-prep` (or `just release-prep X.Y.Z`; the version is required for `X.Y.Z-rc.N`) |
| 2. Pull request | Push the `release/vX.Y.Z` branch and open the PR with the commands the script prints. Squash-merge it when CI is green. |
| 3. Tag | On `main`, after CI is green: `just release-tag` |
| 4. Approve | In the Actions run, open the summary of the `assemble` job. Check the commit, the image index digest and `SHA256SUMS`. Then approve the `release` deployment of the `publish` job. |
| 5. Verify | The `verify` job checks the finished release as an anonymous operator. Read its result. |

What the scripts do:

- `just release-prep` checks a clean tree, branch `main` equal to `origin/main`, and a green "CI OK" on that commit. It runs `release-plz` on a new branch (the version comes from the Conventional Commits, or from the version you give), updates `Cargo.toml`, `Cargo.lock` and `CHANGELOG.md`, runs `cargo check`, and commits. It does not push.
- `just release-tag` checks `main`, the clean tree, the release commit `chore(release): vX.Y.Z`, the version and changelog, that the tag does not exist yet, "CI OK", and that your SSH key is in `.github/allowed_signers`. It prints the `git tag -s` and `git push` commands. They run only after you type the tag. `just release-tag --print-only` prints and stops.

### Release candidates and the first final release

`release-plz` 0.5.0 finds the last release from tags of the form `vX.Y.Z` only; it does not see
pre-release tags (`vX.Y.Z-rc.N`). So `just release-prep` refuses, and the release is prepared by
hand, when the newest tag is a pre-release (every rc after the first, and the final after rcs), or
when release-plz writes no new changelog section. To prepare it by hand, with the same checks:

1. On `main`, clean and equal to `origin/main`, with "CI OK" green on that commit:
   `git switch -c release/vVERSION`.
2. Set `version` under `[workspace.package]` in `Cargo.toml`, then `cargo update --workspace` and
   `cargo check --workspace --locked`.
3. Add a `## [VERSION](https://github.com/OWNER/REPO/releases/tag/vVERSION) - YYYY-MM-DD` section
   above the previous one in `CHANGELOG.md`, with the `feat`/`fix` pull requests since the last tag
   (`git log vLAST..HEAD`) under Added, Fixed and Other, in the same format. Keep older sections
   as they are. For a final release after rcs, list everything since the previous final release
   (or since the start), so the final's notes stand alone.
4. Commit with the subject `chore(release): vVERSION` (`just release-tag` checks it), push and open
   the pull request as usual.

If `just release-prep` stopped after creating the release branch, go back with
`git switch --discard-changes main && git branch -D release/vVERSION` (or `release/next`) first; this drops what release-plz changed.

Before you approve, check that the Docker Hub token has not expired.

What the workflow does on a tag:

1. `meta` stops the run unless the tag is annotated and signed by an allowed key, points at the commit that triggered the run, the commit is on `main`, "CI OK" passed, the version matches `Cargo.toml`, and `CHANGELOG.md` has a section for it.
2. `lint`, `deny`, `image` (amd64 and arm64), `cli-macos` and `assemble` build, scan and package everything. They can only read the repository and hold no secret.
3. `publish` is the only job with the `release` environment. After your approval it checks that the bundle equals what you saw, pushes the image to both registries, signs it, signs `SHA256SUMS`, and makes the attestations.
4. `github-release` creates the release as a draft, uploads the files, compares the uploaded hashes, and publishes it.
5. `verify` downloads the release without credentials and checks it.

## 10. Pre-releases

Cut `vX.Y.Z-rc.N` before `vX.Y.Z`, because a dry run cannot test signing or publishing. The first release is `v0.1.0-rc.1`, then `v0.1.0`.

```bash
just release-prep 0.1.0-rc.1
```

A pre-release is marked as a pre-release on GitHub and its image only gets the tag `X.Y.Z-rc.N` (no `X.Y`). The tag filter of the workflow accepts only `vX.Y.Z` and `vX.Y.Z-rc.N`.

## 11. Dry runs

`workflow_dispatch` (run it by hand from the Actions tab) and pull requests that change release files (`release.yml`, `.github/allowed_signers`, `scripts/release*.sh`, `scripts/run.sh.in`, `scripts/image.sh`, `docker/**`, `Cargo.lock`) run a dry run.

| A dry run does | A dry run does not |
|---|---|
| Check the version, run `shellcheck` and `cargo deny` | Check the tag, its signature or "CI OK" |
| Build the image and all binaries, scan, package, write SBOMs | Use the `release` environment, the Docker Hub token or an OIDC token |
| Render `run.sh` and test it offline | Push an image, sign, attest or create a release |
| Write the job summary (files are kept for 1 day) | Test the publish steps |

## 12. When a release is broken

Never re-tag, move a tag or edit a published release. Ship the next patch version (`vX.Y.Z+1`) with the fix and say in the changelog what was wrong. If the `verify` job fails after publication, treat it as an alarm and do the same.

If the failure is before approval, nothing was published. Fix the cause on `main`. A tag that already exists on `origin` cannot be reused; `just release-tag` refuses it. Use the next version.

## 13. Docker Hub token: rotation and leak

**Rotate** once a year, or at any doubt: generate a new token (Read & Write, no Delete, 1 year), replace the `DOCKERHUB_TOKEN` environment secret, revoke the old token, set the next reminder.

**If it leaks:** revoke it on Docker Hub first, then create and store a new one.

| A leaked token can | A leaked token cannot |
|---|---|
| Push unsigned or fake images to Docker Hub | Make an image pass verification (the signature needs the GitHub workflow identity) |
| Delete signatures on Docker Hub | Change an `X.Y.Z` tag that is immutable |

Operators who verify with cosign and pull by digest are not affected by an unsigned image. Look at the Docker Hub activity log for pushes you did not make.

## 14. SLSA

The GitHub artifact attestations reach **SLSA Build Level 2**. Level 3 needs the build in a reusable workflow; that is later work. macOS binaries are not promised to be reproducible.
