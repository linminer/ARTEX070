#!/usr/bin/env bash
#
# check-changelog-entry.sh — require a PR to add a changelog entry.
#
# Fails unless the change adds at least one new bullet under the
# `## [Unreleased]` heading of CHANGELOG.md, compared against a base ref. Two
# recent fix PRs merged with no entry and had to be reconstructed at
# release-cut time; this makes the entry a gate instead of a convention.
#
# A PR that genuinely needs no entry (pure CI, docs, or test plumbing) can carry
# the `skip-changelog` label, in which case CI skips this job entirely and never
# runs this script.
#
# Usage: scripts/check-changelog-entry.sh [BASE_REF]
#   BASE_REF defaults to origin/main. Compared point is
#   `git merge-base BASE_REF HEAD` when computable, else BASE_REF.
#
# Exit codes: 0 = a new Unreleased bullet was added; 1 = none was added.
set -euo pipefail

base_ref="${1:-origin/main}"
changelog="CHANGELOG.md"

if [ ! -f "$changelog" ]; then
  echo "check-changelog-entry: $changelog not found" >&2
  exit 1
fi

if base_sha="$(git merge-base "$base_ref" HEAD 2>/dev/null)"; then
  :
else
  base_sha="$base_ref"
fi

# Print the bullet lines ("- ...") that sit under the first `## [Unreleased]`
# heading, up to the next `## ` heading. Reads CHANGELOG.md from stdin.
unreleased_bullets() {
  awk '
    /^## \[Unreleased\]/ { in_section = 1; next }
    in_section && /^## / { in_section = 0 }
    in_section && /^- / { print }
  '
}

base_bullets="$(git show "$base_sha:$changelog" 2>/dev/null | unreleased_bullets || true)"
head_bullets="$(unreleased_bullets <"$changelog")"

# A new entry exists if HEAD has an Unreleased bullet that the base did not.
# `comm -13` prints lines only in HEAD (the sorted sets make set difference
# order-independent, so a released bullet moving out of Unreleased never counts
# as "added").
added="$(comm -13 <(printf '%s\n' "$base_bullets" | sort -u) \
                  <(printf '%s\n' "$head_bullets" | sort -u) | grep -c '^- ' || true)"

if [ "$added" -gt 0 ]; then
  echo "check-changelog-entry: found $added new '## [Unreleased]' bullet(s). ✓"
  exit 0
fi

echo "check-changelog-entry: no new bullet under '## [Unreleased]' in $changelog." >&2
echo "Add a '- ...' line describing your change under '## [Unreleased]'," >&2
echo "or apply the 'skip-changelog' label if this PR needs no changelog entry." >&2
exit 1
