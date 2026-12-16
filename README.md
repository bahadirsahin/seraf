# seraf

[![CI](https://github.com/bahadirsahin/seraf/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bahadirsahin/seraf/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bahadirsahin/seraf/badge)](https://scorecard.dev/viewer/?uri=github.com/bahadirsahin/seraf)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Self-hosted secrets and config server for CI runners.**
Replace plaintext env files on your Linux runners with values fetched on demand, over mutual TLS, from a single hardened container.

> [!WARNING]
> **Pre-alpha: nothing works yet.** The design is settled and implementation has just started.
> Don't use Seraf for real secrets until `v0.1.0` is released.

## How it will work

```bash
# once per runner: enroll with a one-time token created in the admin UI
# (the token is typed at a prompt, never passed as an argument)
sudo seraf enroll --server seraf.internal:8443 --ca-fingerprint sha256:AB12…9F --name runner-01

# in pipelines: read a value, or run a command with variables injected
seraf get DB_PASSWORD
seraf run --only DB_USER,DB_PASSWORD -- ./deploy.sh
```

- **`serafd`**: one container with the database, the gRPC API for runners and the admin UI. Values are encrypted at rest (AES-256-GCM, envelope encryption) and the server starts **sealed** until an operator unseals it.
- **`seraf`**: a static CLI for runners. Each runner authenticates with its own client certificate.
- **Variables** work like Bitbucket Pipelines variables: flat names such as `CRED_1`, workspace, repository and deployment scopes, and a *secured* flag for credentials. Plain configuration values live next to secrets.
- **Admin UI** is reachable only through an SSH tunnel. Admin users are created from inside the container, never from the UI, and must use TOTP.

## Project layout

| Path | What it is |
|---|---|
| `crates/serafd` | Server daemon |
| `crates/seraf` | Runner CLI |
| `crates/seraf-core` | Shared types (variable names, scopes) |
| `crates/seraf-store` | Encrypted store: keystore, key hierarchy and SQLite layer |
| `crates/seraf-proto` | gRPC API (`proto/seraf/v1`) |
| `docker` | Container image (`Dockerfile`), see [docs/container.md](docs/container.md) |
| `scripts` | Helper scripts (image build, commit check) |
| `docs/operations.md` | Running `serafd`: init, unseal, status, exit codes |
| `docs/adr` | Architecture decision records |

## Development

Requires [rustup](https://rustup.rs) (the toolchain is pinned in `rust-toolchain.toml`), [just](https://just.systems) and Docker. The container image is described in [docs/container.md](docs/container.md).

```bash
just setup   # install git hooks (prek)
just check   # everything CI runs: fmt, clippy, tests, deny, machete, typos, workflow lint,
             # image lint, build, smoke test and scan (needs Docker)
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for branching, commit and pull request conventions.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
