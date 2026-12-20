# 30. Who creates release tags

- Status: Accepted (amends [ADR 0013](0013-release-tags-are-created-locally-and-signed.md) and [ADR 0021](0021-release-and-supply-chain.md))
- Date: 2026-12-20

## Context

ADR 0013 says the maintainer prepares a release locally and signs the tag. ADR 0021 says `just release-tag` prints the commands and runs them only after the maintainer types the version. ADR 0013 also says a release needs "two things that only the maintainer has": the SSH signing key and the approval on GitHub.

Release candidates are frequent. Every check before a tag is automatic: the clean tree, `main`, "CI OK" on the commit, the version, the changelog and the signing setup. Typing the version adds no check.

In this ADR, a **session** is an automated assistant that works on the maintainer's machine, with the maintainer's tools and logins. Some sessions coordinate work for the maintainer. Other sessions work on one task in their own branch.

## Decision

`just release-tag` gets an automatic mode:

```
just release-tag --tag vX.Y.Z-rc.N --commit <40 hex digits>
just release-tag --tag vX.Y.Z --commit <40 hex digits> --final
```

- A session that coordinates work for the maintainer, on the maintainer's machine, may create **release candidate** tags with `--tag` and `--commit`, once every check of `just release-tag` passes. The session names the tag and the commit it expects. If the checkout, `main` or the version differs, the command stops and creates nothing.
- A **final version** needs the maintainer's yes first. Only then is `--final` added. The command refuses `--final` for a release candidate, and refuses a final version without it.
- The maintainer always gives the approval of the `release` environment, for candidates too.
- Other sessions never create release tags.
- Interactive mode stays: `just release-tag` without arguments waits until the version is typed.
- Sessions must use a GitHub login that cannot give the `release` approval. This is a working rule. GitHub does not enforce it.

## Consequences

- **The signing key can now be used without a human act.** A session can run the command, and git signs with the key through the maintainer's agent or key file. ADR 0013's "two things that only the maintainer has" is no longer true. This ADR replaces it. A tag signature now shows that the tag came from the maintainer's machine, not that the maintainer did something.
- **For a release candidate, the approval of the `release` environment is meant to be the one human gate.** That depends on the rule about the sessions' login above. The maintainer must read the summary of the `assemble` job (image digest and `SHA256SUMS`) each time.
- For a final version there are meant to be two: the maintainer's yes before the tag, and the approval.
- The release workflow checks the tag, its signature, the commit and "CI OK" again, whoever created the tag (ADR 0021). The approval comes after that.
- The daily `release-watch` is the safety net. It fails if the certificate that signed a release does not name the `release` environment, or if the run that signed it has no approval.
- `--final` guards against mistakes. It is **not a security control**. It must be typed on purpose, but whoever can run the command can type it.
- What the tool cannot enforce:
  - that the maintainer really said yes before a final version;
  - who uses the maintainer's GitHub login. The command can't see which login a session has;
  - that "session" means a coordinating session. The tool cannot tell sessions apart. This is a rule, not a check.
- The tool does these extra checks in automatic mode: the arguments, HEAD equals `--commit`, the version equals `--tag`, one more check just before tagging (clean tree, `main` and the tag on origin), a 60-second limit and no input for signing, and a check after the push that origin has exactly the object that was made. If a check fails before the push, nothing is pushed. After a failed push, the command deletes the local tag only if this run made it and origin does not have it.
- A refusal says what was done and what was left. The command prints that only the maintainer approves the `release` environment.
