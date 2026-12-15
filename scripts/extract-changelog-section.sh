#!/usr/bin/env bash
# Print the body of the CHANGELOG section "## [<version>]": the lines after that
# heading up to (not including) the next "## [" heading, with leading and
# trailing blank lines removed. The version is matched literally (no leading v).
# Exit 1 with nothing on stdout when the section is missing or empty.
#
# With --title, instead print the release-title summary carried in the heading
# after an em-dash: "## [<version>] - <date> — <summary>" prints "<summary>"
# (a plain " -- " double-hyphen separator is accepted too). Exit 1 with no output
# when the section, or its summary suffix, is missing — the release workflow then
# falls back to the bare tag as the title, so the suffix is optional.
#
# Usage: scripts/extract-changelog-section.sh [--title] <version> [changelog]
#        (changelog defaults to CHANGELOG.md)
set -euo pipefail

mode=body
if [ "${1:-}" = "--title" ]; then
  mode=title
  shift
fi

if [ $# -lt 1 ] || [ $# -gt 2 ] || [ -z "$1" ]; then
  echo "usage: $0 [--title] <version> [changelog]" >&2
  exit 2
fi
version=$1
changelog=${2:-CHANGELOG.md}

if [ "$mode" = title ]; then
  # The "## [<version>]" heading line itself, or empty when the section is absent.
  heading=$(awk -v head="## [$version]" '
    { sub(/\r$/, "") } # tolerate a CRLF checkout
    index($0, "## [") == 1 {
      rest = substr($0, length(head) + 1)
      if (substr($0, 1, length(head)) == head && (rest == "" || rest ~ /^[ \t]/)) { print; exit }
    }
  ' "$changelog")
  if [ -z "$heading" ]; then
    exit 1
  fi
  # Strip up to and including the first " — " (em-dash) or " -- " separator. The
  # date uses a single-hyphen " - ", so it is never mistaken for the summary.
  summary=${heading#*" — "}
  if [ "$summary" = "$heading" ]; then
    summary=${heading#*" -- "}
  fi
  if [ "$summary" = "$heading" ]; then
    exit 1 # no separator → no summary
  fi
  summary=$(printf '%s' "$summary" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
  if [ -z "$summary" ]; then
    exit 1
  fi
  printf '%s\n' "$summary"
  exit 0
fi

body=$(awk -v head="## [$version]" '
  { sub(/\r$/, "") } # tolerate a CRLF checkout
  index($0, "## [") == 1 {
    if (found) exit
    rest = substr($0, length(head) + 1)
    if (substr($0, 1, length(head)) == head && (rest == "" || rest ~ /^[ \t]/)) { found = 1; next }
  }
  found { print }
' "$changelog")

# Trim leading blank lines ($(...) already drops the trailing ones).
body=$(printf '%s\n' "$body" | sed '/./,$!d')

if [ -z "$body" ]; then
  exit 1
fi
printf '%s\n' "$body"
