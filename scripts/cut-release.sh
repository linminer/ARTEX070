#!/usr/bin/env bash
# Cut a release by rewriting CHANGELOG.md: move the current "## [Unreleased]"
# body into a new dated "## [<version>] - <today> — <summary>" section and leave
# a fresh, empty "## [Unreleased]" behind. Keep-a-Changelog section order and
# formatting are preserved; the moved body keeps its "### Added/Changed/Fixed"
# subsections verbatim.
#
# This script does NOT commit, push tags, or open a PR. It edits CHANGELOG.md in
# place and prints the follow-up commands to run by hand. See docs/RELEASING.md.
#
# Usage: scripts/cut-release.sh <version> <summary> [changelog]
#        <version>   x.y.z (a leading "v" is accepted and stripped)
#        <summary>   short release-title summary for the heading's em-dash suffix
#        changelog   defaults to CHANGELOG.md
#
# Exit codes: 2 bad usage, 3 nothing to release / section conflict.
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: $0 <version> <summary> [changelog]" >&2
  exit 2
fi

version=${1#v}
summary=$2
changelog=${3:-CHANGELOG.md}

if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "error: version '$version' is not x.y.z" >&2
  exit 2
fi

if [ ! -f "$changelog" ]; then
  echo "error: changelog '$changelog' not found" >&2
  exit 2
fi

if ! grep -Eq '^## \[Unreleased\]' "$changelog"; then
  echo "error: no '## [Unreleased]' section in $changelog" >&2
  exit 3
fi

if grep -Eq "^## \[${version//./\\.}\]" "$changelog"; then
  echo "error: section [$version] already exists in $changelog" >&2
  exit 3
fi

date=$(date +%F)
newhead="## [$version] - $date — $summary"

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

# Pass 1: move the Unreleased body under the new heading, leaving Unreleased empty.
# cap=1 while buffering the Unreleased body; it is flushed (trimmed to its first
# and last non-blank lines) under the new heading at the next "## [" heading, or
# at EOF when Unreleased is the final section.
awk -v newhead="$newhead" '
function flush(   i, first, last) {
  flushed = 1
  first = -1; last = -1
  for (i = 0; i < n; i++) {
    if (buf[i] ~ /[^ \t]/) {
      if (first == -1) first = i
      last = i
    }
  }
  if (first == -1) {
    print "error: [Unreleased] section is empty; nothing to release" > "/dev/stderr"
    exit 3
  }
  print ""
  print newhead
  print ""
  for (i = first; i <= last; i++) print buf[i]
}
{ sub(/\r$/, "") }
cap == 1 {
  if (index($0, "## [") == 1) {
    flush()
    print ""
    cap = 0
    print
    next
  }
  buf[n++] = $0
  next
}
{
  print
  if ($0 ~ /^## \[Unreleased\]/) { cap = 1; n = 0 }
}
END { if (cap == 1 && !flushed) { flush(); print "" } }
' "$changelog" > "$tmp"

mv "$tmp" "$changelog"
trap - EXIT

tag="v$version"
cat <<EOF
Rewrote $changelog: moved [Unreleased] into "$newhead".

Next steps (run by hand — this script changes nothing else):

  1. Open the release PR:
       git switch -c chore/release-cut-$version
       git add $changelog
       git commit -m 'chore(release): cut $version'
       git push -u origin chore/release-cut-$version
       gh pr create --title 'chore(release): cut $version' \\
         --body 'Cut $tag from CHANGELOG [Unreleased].'

  2. After the PR merges, tag the merge commit and push it (release.yml then
     builds and publishes the GitHub Release — do NOT 'gh release create'):
       git switch main && git pull
       git tag -a $tag -m '$tag — $summary' <merge-commit>
       git push origin $tag
EOF
