# seraf

seraf is a self-hosted secrets and configuration server for Linux CI runners. You enter each value once, on the server. Runners fetch what they are allowed to read, when a job needs it, over mutual TLS. The server is one hardened container (`serafd`). On a runner you use one small command, `seraf`.

It works the same with GitHub Actions, Bitbucket Pipelines or any other CI system, because a job only needs to run a command.

## Where to start

| I want to… | Read |
|---|---|
| check a release and install it | [Install and verify a release](release.md) |
| run the server container | [Run the server container](container.md) |
| set it up, unseal it, back it up, manage variables, identities and the admin UI | [Operate serafd](operations.md) |
| connect a runner and read values in a pipeline | [Install and use seraf on a runner](runners.md) |
| understand why it is built this way | [Architecture decision records](adr/index.html) |

The [README](https://github.com/bahadirsahin/seraf#readme) has the short version: what seraf is, a quick start, the security model and the roadmap. To report a vulnerability, read [SECURITY.md](https://github.com/bahadirsahin/seraf/blob/main/SECURITY.md) first.

## About these pages

- This site is built from the `main` branch and can describe changes that are not released yet. For a released version, read the `docs/` folder at its tag.
- This site has no analytics, no cookies and loads nothing from other sites. Search runs in your browser. The host that serves the pages keeps its own access logs.
- A mistake? The pages are Markdown files in the `docs` folder of the [repository](https://github.com/bahadirsahin/seraf). A pull request is welcome.
