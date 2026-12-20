<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/seraf-logo-dark.svg">
  <img src="docs/assets/seraf-logo.svg" alt="seraf" width="380">
</picture>

### Self-hosted. Sealed. Secret.

Secrets and config for CI runners, fetched on demand over mutual TLS from one hardened container.

[![CI](https://github.com/bahadirsahin/seraf/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bahadirsahin/seraf/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bahadirsahin/seraf/badge)](https://scorecard.dev/viewer/?uri=github.com/bahadirsahin/seraf)
[![Release](https://img.shields.io/github/v/release/bahadirsahin/seraf?include_prereleases)](https://github.com/bahadirsahin/seraf/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[Quick start →](#quick-start)

</div>

> [!WARNING]
> **Pre-1.0 software.** The storage format and the API can still change between 0.x releases. Read the [security model](#security-model) and the [status](#status-and-roadmap) before you trust it with real secrets.

-----

## What is seraf?

seraf is a self-hosted secrets and configuration server for Linux CI runners. Instead of copying values onto every runner or into every pipeline:

- You enter each value **once**, on the server.
- A runner **fetches** the values a job needs, **when** the job needs them, and keeps them off disk.
- Everything is **encrypted at rest**, and the server starts **sealed**: nothing can be read until an operator unseals it.

It has two programs:

| Program | Where it runs | What it does |
|---|---|---|
| `serafd` | One container | Stores variables, encrypted, in SQLite. Serves them to enrolled runners over gRPC with mutual TLS |
| `seraf` | Each runner | Static CLI. Enrolls the runner, then reads variables for the current job |

Variables are plain configuration or **secured** credentials, and live in three scopes (the most specific wins):

| Scope | Visible to |
|---|---|
| global | every repository and environment |
| repository | one repository, all its environments |
| environment | one environment of one repository (for example `production`) |

A secured value is write-only: it can be replaced but never shown again. What a runner may read is decided on the server by its **identity** and the **rules** you give it, not by what the job claims.

-----

## Quick start

You need a Linux host with Docker, [cosign](https://github.com/sigstore/cosign/releases) 3 or newer, and `curl`. Nothing below pipes a download into a shell: every file is verified before you use it. The full details are in [docs/release.md](docs/release.md).

**1. Download and verify the release.** Pick the version, then fetch three files from its [release page](https://github.com/bahadirsahin/seraf/releases):

```bash
VERSION=0.5.0   # the version you want to install
BASE=https://github.com/bahadirsahin/seraf/releases/download/v$VERSION
curl -fLO "$BASE/SHA256SUMS"
curl -fLO "$BASE/SHA256SUMS.sigstore.json"
curl -fLO "$BASE/run.sh"
```

`SHA256SUMS` is signed by this repository's release workflow. Check the signature against the **exact** identity of the version you asked for, so an older signed release cannot be swapped in:

```bash
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push
```

It must print `Verified OK`. If it fails, stop. Then check `run.sh` against the signed list:

```bash
grep ' run.sh$' SHA256SUMS | sha256sum -c -     # macOS: shasum -a 256 -c -
```

**2. Deploy the image.** `run.sh` is rendered for this release only (version, commit, image digest and CLI hashes are fixed inside it). Read it, then run it. It verifies the image signature with cosign, pulls the image **by digest**, and starts the container with the [hardened settings](docs/container.md):

```bash
bash run.sh verify    # checks everything, changes nothing
bash run.sh deploy --server-name ci.example.org --server-name 10.0.0.7
```

List every DNS name and IP address your runners use to reach the server. They go into the server certificate, and runners refuse a name that is not in it. `deploy` refuses to start without at least one. You can also set them with `SERAF_SERVER_NAMES=ci.example.org,10.0.0.7`.

**3. Create the encrypted store.** It asks for a passphrase twice, then shows a **recovery key** once. Write the key down and keep it away from the server:

```bash
docker exec -it serafd /serafd init
```

After every restart the server is sealed. Unseal it with `docker exec -it serafd /serafd unseal`.

**4. Add a variable and a runner.** Values are typed at the terminal or piped on stdin, never passed as arguments:

```bash
docker exec -it serafd /serafd var set --repo myapp --env production --create DB_PASSWORD
docker exec serafd /serafd identity add runner-01
docker exec serafd /serafd rule add runner-01 --repo myapp --env production
docker exec serafd /serafd token create runner-01
```

`token create` prints a one-time enrollment token **once**, the server's CA pin, and the `seraf enroll` line to run on the runner.

**5. Install the CLI and enroll the runner** (on the runner). Copy the `seraf enroll` line that `token create` printed. The token is asked for at a prompt (or read with `--token-stdin`), never passed as an argument:

```bash
sudo bash run.sh install-cli --dest /usr/local/bin
sudo seraf enroll --server ci.example.org:8443 --ca-pin sha256:<pin> --owner <ci-user>
seraf status
seraf ls --repo myapp --env production
```

Secured values are not printed to a terminal. In a job, use `seraf run -- <command>` or pipe `seraf get NAME` into the tool that needs it.

`--owner` is the account your jobs run as; it owns the credential files. As root, `enroll` requires it, and every parent directory of the config directory must belong to root and be closed to group and others (the default `/etc/seraf` is fine). `--ca-pin` (alias `--pin`) makes `seraf` talk only to a server whose CA matches the pin. Nothing is sent to a server that does not.

Renewal is not automatic: run `seraf renew` once a day, for example from a systemd timer or cron. It does nothing until less than a third of the certificate's lifetime is left (`--force` renews anyway). The server's answer replaces the CA bundle only if it still holds a CA this machine already trusts, so a server that changed to an entirely new CA needs a new enrollment. `seraf unenroll` revokes the runner's certificates on the server and deletes the local files.

-----

## Usage

### On the server

Everything runs inside the container with `docker exec`. These commands exist today; see [docs/operations.md](docs/operations.md) for all of them, exit codes, the recovery key, and the rekey, backup and restore runbook.

| I want to… | Command |
|---|---|
| create the store (first start only) | `docker exec -it serafd /serafd init` |
| unseal after a restart | `docker exec -it serafd /serafd unseal` |
| see the seal state (`uninitialized`, `sealed`, `unsealed`) | `docker exec serafd /serafd status` |
| set a variable (value typed twice, never shown) | `docker exec -it serafd /serafd var set --repo myapp --env production DB_PASSWORD` |
| read a value from stdin (input with a line break is saved as multiline) | `… \| docker exec -i serafd /serafd var set --repo myapp --stdin TLS_KEY` |
| store a binary file, such as a keystore (up to 48 KiB) | `docker exec -i serafd /serafd var set --repo myapp --format file --file-name release.jks --stdin KEYSTORE < release.jks` |
| list variables (names and metadata, never values) | `docker exec serafd /serafd var ls --repo myapp` |
| add a runner, and say what it may read | `docker exec serafd /serafd identity add runner-01` then `rule add runner-01 --repo myapp` |
| create a one-time enrollment token | `docker exec serafd /serafd token create runner-01` |
| change the passphrase | `docker exec -it serafd /serafd passphrase change` |
| use the recovery key after losing the passphrase | `docker exec -it serafd /serafd unseal --recovery` |
| replace the master key after a leak | `docker exec -it serafd /serafd rekey` |
| back up the database while it runs | `docker exec serafd /serafd backup > seraf-backup.db` |

Passphrases, recovery keys and values are read from the terminal or stdin only, never from arguments, environment variables or files.

### On a runner

| I want to… | Command |
|---|---|
| read one value (plain values print as stored; a secured value is refused on a terminal unless `--reveal`) | `seraf get DB_PASSWORD` |
| read an older version | `seraf get DB_PASSWORD --version 2` |
| write a value to a private file (mode 0600), such as a key or a keystore | `seraf get DEPLOY_KEY --to-file "$dir/id_ed25519"` (`$dir` from `mktemp -d`) |
| pipe a secret into another tool | `seraf get REGISTRY_TOKEN \| docker login -u ci --password-stdin registry.example.com` |
| list the names, scopes and versions this runner can read (never the values) | `seraf ls` (`--json` for scripts); outside a CI job it needs `--repo NAME` or a default repository from `seraf enroll --default-repo` |
| show the server, this runner's identity and certificate, and the context | `seraf status` |
| run a command with the variables as env vars | `seraf run -- ./deploy.sh` |
| run with only some variables | `seraf run --only DB_USER,DB_PASSWORD -- ./deploy.sh` |
| give a command a file variable (its path is in `KEYSTORE_FILE`; the file is removed when the command ends) | `seraf run --only KEYSTORE -- ./gradlew assembleRelease` |
| prefix every name | `seraf run --prefix APP_ -- ./app` |
| export plain variables as shell `export` lines, or as JSON (file variables are left out) | `seraf export` · `seraf export --format json` |
| include secured variables in the export (never to a terminal) | `seraf export --include-secured --only DB_PASSWORD` |
| renew the runner certificate when it is due | `seraf renew` |
| take this runner out of service | `sudo seraf unenroll` |

Every command accepts `--repo`, `--env` and `--no-env` to set the context, and `--config-dir` for the directory with `client.toml`, `ca.pem` and the credentials.

Exit codes, for scripts:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Any other error |
| 2 | Not found |
| 3 | Denied, not enrolled, or the certificate is no longer valid |
| 4 | Server sealed, unreachable or rate-limiting |
| 5 | Incompatible `seraf` and `serafd` versions |
| 64 | Usage error |

`seraf run` replaces itself with your command, so the exit code is the command's. 126 means it could not be executed and 127 that it was not found. `seraf run` and `seraf export` refuse variable names that change how programs start, such as `PATH`, `LD_*`, `NODE_OPTIONS` or `GIT_SSH_COMMAND`. That list cannot be complete, so give write access to variables only to people you trust with the jobs that read them.

The repository and environment of a job are detected from the CI platform when possible. Otherwise they come from flags, `SERAF_*` variables or `client.toml`. Detected values only select among the variables the runner is already allowed to read. They never grant access.

-----

## CI snippets

seraf supports two platforms equally: **Bitbucket Pipelines** and **GitHub Actions**. Both use self-hosted Linux runners with `seraf` installed and enrolled.

<table>
<tr>
<th>Bitbucket Pipelines</th>
<th>GitHub Actions</th>
</tr>
<tr>
<td>

```yaml
pipelines:
  branches:
    main:
      - step:
          name: Deploy
          deployment: production
          runs-on:
            - self.hosted
            - linux.shell
          script:
            - seraf run -- ./deploy.sh
```

</td>
<td>

```yaml
jobs:
  deploy:
    runs-on: [self-hosted, linux]
    env:
      SERAF_ENV: production
    steps:
      - uses: actions/checkout@v4
      - run: seraf run -- ./deploy.sh
```

</td>
</tr>
<tr>
<td>

Repository and environment come from `BITBUCKET_REPO_SLUG` and `BITBUCKET_DEPLOYMENT_ENVIRONMENT`.

</td>
<td>

The repository comes from `GITHUB_REPOSITORY`. GitHub sets no variable for the job's environment name, so pass it with `SERAF_ENV` (or `--env`).

</td>
</tr>
</table>

`seraf run` puts the values in the environment of the command it starts, not in the calling shell.

-----

## Install

### Server: container image

The image is distroless, runs as a non-root user, and is signed with [Sigstore](https://www.sigstore.dev) (keyless).

| Registry | Image |
|---|---|
| Docker Hub | `docker.io/bahadirsahin/serafd` |
| GitHub Container Registry | `ghcr.io/bahadirsahin/serafd` |

Both carry the same multi-arch build (amd64 and arm64) with the same digest. Tags are `X.Y.Z` and `X.Y`; there is no `latest`. **Pull by digest.** `run.sh deploy` does this for you after checking the signature. To check by hand, use the digest from the release notes:

```bash
cosign verify docker.io/bahadirsahin/serafd@sha256:<digest> \
  --certificate-identity "https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push
```

<details>
<summary><b>Run the container yourself (hardened settings)</b></summary>

Prefer `run.sh deploy`: it uses the same flags and refuses an unverified image. By hand, with `IMAGE` set to the verified `image@sha256:<digest>`:

```bash
docker run -d \
  --name serafd \
  --restart unless-stopped \
  --read-only \
  --user 65532:65532 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /run:rw,noexec,nosuid,size=1m,mode=0700,uid=65532,gid=65532 \
  --tmpfs /tmp:rw,noexec,nosuid,size=8m,mode=0700,uid=65532,gid=65532 \
  --pids-limit 256 \
  --memory 256m --memory-swap 256m \
  --ulimit core=0 \
  -p 8443:8443 \
  -v serafd-data:/data \
  "$IMAGE" serve --server-name ci.example.org --server-name 10.0.0.7
```

Every flag is explained in [docs/container.md](docs/container.md).

</details>

### Runner: CLI

| Platform | Archive |
|---|---|
| Linux x86_64 | `seraf-X.Y.Z-x86_64-linux.tar.gz` |
| Linux aarch64 | `seraf-X.Y.Z-aarch64-linux.tar.gz` |
| macOS Apple silicon | `seraf-X.Y.Z-aarch64-macos.tar.gz` |
| macOS Intel | `seraf-X.Y.Z-x86_64-macos.tar.gz` |

They are on the [GitHub Releases](https://github.com/bahadirsahin/seraf/releases) page with `SHA256SUMS`, its signature, SBOMs and build provenance. The simplest safe way is `bash run.sh install-cli`, which checks the archive against a hash fixed in the verified script. It installs to `/usr/local/bin` by default, which usually needs `sudo`; use `--dest DIR` for a directory you own. There is no install script to pipe into a shell, and no self-update.

<details>
<summary><b>Verify and install by hand, and the macOS quarantine step</b></summary>

After verifying `SHA256SUMS` (Quick start, step 1), download the archive for your platform and check it:

```bash
curl -fLO "$BASE/seraf-$VERSION-x86_64-linux.tar.gz"
grep " seraf-$VERSION-x86_64-linux.tar.gz\$" SHA256SUMS | sha256sum -c -
tar -xzf "seraf-$VERSION-x86_64-linux.tar.gz"
sudo install -m 0755 "seraf-$VERSION-x86_64-linux/seraf" /usr/local/bin/seraf
```

The macOS binaries are ad-hoc signed, not notarized. If you downloaded the archive with a browser, remove the quarantine mark once, after verifying it:

```bash
xattr -d com.apple.quarantine "./seraf-$VERSION-aarch64-macos/seraf"
```

GitHub build attestations can also be checked with `gh attestation verify`; see [docs/release.md](docs/release.md).

</details>

-----

## How it works

```mermaid
flowchart LR
    R["CI job<br/>(runner with seraf)"] -- "gRPC over mTLS<br/>client certificate per runner" --> S["serafd<br/>(one container)"]
    S --> D[("SQLite<br/>values encrypted<br/>AES-256-GCM")]
    A["Operator"] -- "docker exec:<br/>init · unseal · var · token" --> S
```

1. An operator creates the store with a passphrase. A random master key is generated and wrapped by a key derived from the passphrase (Argon2id). The recovery key is a second way to unwrap it.
2. Each value is encrypted with its own data key, which is wrapped by the master key. The ciphertext is bound to the variable's scope, name and version, so swapped or renamed rows are detected.
3. The master key lives only in memory. A restart seals the server until an operator unseals it.
4. Each runner enrolls once with a one-time token and gets its own client certificate from the server's internal CA. Every request is authenticated with it, and the server decides what the runner may read.

-----

## Security model

- Values are encrypted at rest. The server is **sealed** until an operator unseals it from inside the container, with a passphrase read only from the terminal.
- Runners authenticate with their own client certificates (mutual TLS).
- Admin users are created only from inside the container, and the admin UI is reachable only through an SSH tunnel.
- The image is distroless and non-root, with a read-only root filesystem and no shell. Releases are signed keylessly with Sigstore and carry an SBOM and build provenance.
- seraf does **not** defend against root on the server host, root on a runner, or the memory of an unsealed server. See the scope in [SECURITY.md](SECURITY.md).

Design decisions are recorded as [architecture decision records](docs/adr/README.md). The most relevant ones:

| ADR | Topic |
|---|---|
| [0003](docs/adr/0003-grpc-over-mutual-tls-for-the-runner-api.md) | gRPC over mutual TLS |
| [0005](docs/adr/0005-envelope-encryption-sealed-on-start-unsealed-from-the-container.md) | Envelope encryption, sealed on start |
| [0009](docs/adr/0009-runner-enrollment-with-one-time-tokens.md) | Runner enrollment with one-time tokens |
| [0010](docs/adr/0010-a-cli-for-runners-secrets-stay-out-of-argv-and-files.md) | Secrets stay out of argv and files |
| [0015](docs/adr/0015-encrypted-store-key-hierarchy-and-database-layout.md) | Key hierarchy and database layout |
| [0016](docs/adr/0016-recovery-key-for-the-encrypted-store.md) | Recovery key |
| [0017](docs/adr/0017-ci-neutral-variables-scopes-and-platform-presets.md) | Variables, scopes and platform presets |
| [0018](docs/adr/0018-internal-ca-and-runner-enrollment.md) | Internal CA and runner enrollment |
| [0021](docs/adr/0021-release-and-supply-chain.md) | Release and supply chain |
| [0026](docs/adr/0026-multiline-and-file-variables.md) | Multiline and file variables |

Found a vulnerability? Please report it **privately**, as described in [SECURITY.md](SECURITY.md).

-----

## Status and roadmap

seraf is pre-1.0.

The documentation is also online at [bahadirsahin.github.io/seraf](https://bahadirsahin.github.io/seraf/). It describes the current state of `main`, which can be newer than the release you run.

| Milestone | Delivers | State |
|---|---|---|
| M1 | Encrypted store, `init` / `unseal` / `seal` / `status`, recovery key, `var` commands | done |
| M2 | Internal CA, identities, rules and enrollment tokens, mTLS server, the `seraf` CLI | done |
| M3 · **v0.1.0** | First signed release, backup and restore, command-line management of variables | done |
| M4 · v0.2.0 | Admin UI | done |
| M5 · v0.3.0 | Variable expiry and reminders, the signed webhook, planned CA rotation | done |
| v0.4.0 | Multiline and file variables | done |
| v0.5.0 | Fuzzing, per-identity request limits, transparency-log monitoring, reproducible builds | done |
| v0.6.0 | OIDC job tokens for GitHub Actions (other CI systems follow), `.deb` and `.rpm` packages, a Homebrew tap | planned |
| M6 · **v1.0.0** | Stable API and storage format, after real use of v0.6.0 | planned |


-----

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first for branching, commit and pull request conventions, and the [code of conduct](CODE_OF_CONDUCT.md). To build and test locally you need [rustup](https://rustup.rs), [just](https://just.systems) and Docker:

```bash
just setup   # install git hooks
just check   # everything CI runs
```

-----

## License

Apache-2.0. See [LICENSE](LICENSE).
