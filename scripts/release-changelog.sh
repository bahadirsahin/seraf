#!/usr/bin/env bash
# release-changelog.sh VERSION (ADR 0013). Called by release-prep.sh after `release-plz update`.
# Every crate writes its own "## [VERSION]" section into the root CHANGELOG.md (release-plz.toml), so
# one release gets one section per crate. This merges the consecutive "## [VERSION]" sections into
# one: groups ("### Added", ...) keep their first-seen order, duplicate entries are dropped, and the
# entries of each group are sorted by pull request number, newest first. Must work with bash 3.2.
set -euo pipefail

fail() { echo "release-changelog: $*" >&2; exit 1; }
[ $# -eq 1 ] || fail "usage: release-changelog.sh VERSION"
version="$1"
[ -f CHANGELOG.md ] || fail "CHANGELOG.md not found"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

awk -v v="$version" '
function pr(line,   s) {
    # The last "#NNN" on the line is the pull request number; entries without one sort last.
    s = line; n = 0
    while (match(s, /#[0-9]+/)) { n = substr(s, RSTART + 1, RLENGTH - 1) + 0; s = substr(s, RSTART + RLENGTH) }
    return n
}
function flush(   g, i, j, k, t, cnt, total) {
    total = 0
    for (g = 1; g <= ngroups; g++) total += count[groups[g]]
    if (total == 0) { print "release-changelog: the section for " v " has no entries" > "/dev/stderr"; return 0 }
    print head; print ""
    for (g = 1; g <= ngroups; g++) {
        name = groups[g]; cnt = count[name]
        if (cnt == 0) continue
        for (i = 2; i <= cnt; i++) {          # insertion sort, PR number descending
            t = entry[name, i]; k = pr(t); j = i - 1
            while (j >= 1 && pr(entry[name, j]) < k) { entry[name, j + 1] = entry[name, j]; j-- }
            entry[name, j + 1] = t
        }
        print name; print ""
        for (i = 1; i <= cnt; i++) print entry[name, i]
        print ""
    }
    return 1
}
BEGIN { h = "## [" v "]"; state = 0; ngroups = 0; group = "" }
state < 2 && index($0, h) == 1 { if (state == 0) { head = $0; state = 1 }; group = ""; next }
state == 1 && /^## \[/ { if (!flush()) { failed = 6; exit 6 }; state = 2; print; next }
state == 2 && index($0, h) == 1 { print "release-changelog: a second, separate section for " v > "/dev/stderr"; failed = 5; exit 5 }
state == 1 && /^### / {
    group = $0
    if (!(group in seen_group)) { seen_group[group] = 1; groups[++ngroups] = group; count[group] = 0 }
    next
}
state == 1 && /^- / {
    if (group == "") { group = "### Other"; if (!(group in seen_group)) { seen_group[group] = 1; groups[++ngroups] = group; count[group] = 0 } }
    if (!((group, $0) in seen_entry)) { seen_entry[group, $0] = 1; entry[group, ++count[group]] = $0 }
    next
}
state == 1 && /^[[:space:]]*$/ { next }
state == 1 { print "release-changelog: unexpected line in a release section: " $0 > "/dev/stderr"; failed = 3; exit 3 }
{ print }
END { if (failed) exit failed; if (state == 1 && !flush()) exit 6; if (state == 0) { print "release-changelog: no section for " v > "/dev/stderr"; exit 4 } }
' CHANGELOG.md > "$tmp" || fail "could not merge the CHANGELOG.md sections for $version"
cat "$tmp" > CHANGELOG.md
