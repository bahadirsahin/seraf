#!/usr/bin/env bash
# commit-msg hook: require Conventional Commits, e.g. "feat(cli): add run --only flag".
set -euo pipefail

subject="$(head -n1 "$1")"
types="feat|fix|docs|refactor|perf|test|build|ci|chore|security|revert"

# Commits that git or tools create, and fixups that get squashed away.
if [[ "$subject" =~ ^(Merge |Revert \"|fixup! |squash! |amend! ) ]]; then
    exit 0
fi

if [[ ! "$subject" =~ ^($types)(\([a-z0-9-]+\))?!?:\ [^[:space:]].*$ ]]; then
    {
        echo "Commit message does not follow Conventional Commits:"
        echo "  $subject"
        echo
        echo "Expected: type(scope): summary   e.g. feat(cli): add run --only flag"
        echo "Types: ${types//|/, }"
    } >&2
    exit 1
fi
