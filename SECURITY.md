# Security policy

Seraf stores secrets, so security reports are the most important issues this project receives.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub: **[Report a vulnerability](https://github.com/bahadirsahin/seraf/security/advisories/new)**
(repository → *Security* → *Report a vulnerability*).

Please include:
- the affected version or commit, and component (`serafd`, `seraf` CLI, admin UI, container image);
- steps to reproduce, or a proof of concept;
- the impact you see (what an attacker gains, and what access they need first).

## What to expect

- Acknowledgement within **3 days**.
- An initial assessment within **7 days**.
- A fix, a coordinated disclosure date and a GitHub Security Advisory (with a CVE where applicable). You'll be credited unless you prefer not to be.
- Default disclosure deadline: **90 days** after the report, sooner if a fix ships earlier.

## Supported versions

Seraf is pre-1.0. Only the **latest release** receives security fixes.

## Scope

In scope: the server, the CLI, the container image and its default configuration, the release and signing pipeline.

Out of scope: attacks that require root on the Seraf host or on a runner, or an already unsealed server's memory; deployments that ignore the documented hardening (for example exposing the admin UI without the SSH tunnel); denial of service through resource exhaustion by enrolled runners.

## Verifying releases

Every release is signed with Sigstore (keyless, from this repository's release workflow) and has build provenance attestations. See the README for verification commands.
