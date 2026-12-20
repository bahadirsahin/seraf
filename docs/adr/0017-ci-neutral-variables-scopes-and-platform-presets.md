# 17. CI-neutral variables, scopes and platform presets

- Status: Accepted (amended by [ADR 0027](0027-oidc-job-tokens.md))
- Date: 2026-12-16
- Supersedes [ADR 0008](0008-ci-style-variables-and-scopes.md)

## Context

Plain configuration and secrets should be managed in one place. seraf serves more than one CI platform, so its names and scopes must not belong to one of them. Version 1.0.0 supports Bitbucket Pipelines and GitHub Actions equally.

## Decision

Variables have **flat names** (`CRED_1`; letters, digits and `_`, not starting with a digit). Names are valid environment variable names, so `seraf run` can export them.

There are three scopes: **global**, **repository** and **environment**. An environment is one repository's named environment, for example `production`. The most specific scope wins: environment > repository > global.

A variable is either plain configuration or **secured**. Secured values are write-only and can't be made plain again.

The CLI finds its context (repository and environment) from these sources, in this order:

1. flags
2. `SERAF_*` variables
3. CI context detection
4. `client.toml`

CI context detection uses **platform presets**. A preset maps a platform's built-in environment variables to a repository and an environment. Version 1.0.0 ships exactly two presets:

- Bitbucket Pipelines: `BITBUCKET_REPO_SLUG` gives the repository and `BITBUCKET_DEPLOYMENT_ENVIRONMENT` gives the environment.
- GitHub Actions: `GITHUB_REPOSITORY` gives the repository, and the preset defines how its value maps to a repository slug. GitHub Actions sets no default variable with the job's environment name, so there the environment comes from a flag or a `SERAF_*` variable.

Neither platform is the default. Detection picks the preset whose marker variable is set: `BITBUCKET_BUILD_NUMBER` for Bitbucket Pipelines, `GITHUB_ACTIONS=true` for GitHub Actions. If both match, or neither, nothing is detected. Then flags, `SERAF_*` variables or `client.toml` must give the context.

Detected values are claims made by the job, not proof. They only choose which of the runner's granted variables are returned and never grant access.

Adding a platform later means adding a preset. The scopes do not change.

The stored scope tags (1 global, 2 repository, 3 environment) and the AAD encoding of [ADR 0015](0015-encrypted-store-key-hierarchy-and-database-layout.md) are unchanged. Only the names changed (before: workspace and deployment), so existing stores stay valid.

## Consequences

- Access is still decided by the runner's grants on the server, not by the context the runner claims.
- The names are platform-neutral.
- Presets are small and easy to test.
