#!/usr/bin/env bash
# Tests scripts/cut-release.sh against a fake CHANGELOG in a temp dir.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cut="$here/cut-release.sh"
extract="$here/extract-changelog-section.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail=0
today=$(date +%F)

# --- The happy path: a populated [Unreleased] is moved into a dated section. ---
cat > "$tmp/CHANGELOG.md" <<'EOF'
# Changelog

Preamble line that must be preserved.

## [Unreleased]

### Added

- **Thing**: did a thing (#1).

### Fixed

- **Bug**: squashed it (#2).

## [1.2.2] - 2030-01-01 — Older release

- Older entry.
EOF

if bash "$cut" 1.2.3 "Did the things" "$tmp/CHANGELOG.md" >/dev/null; then
  echo "PASS: cut 1.2.3 exits 0"
else
  echo "FAIL: cut 1.2.3 exited non-zero"
  fail=1
fi

# A fresh, empty [Unreleased] remains, immediately followed by the new heading.
first_after_unreleased=$(awk '/^## \[Unreleased\]/{getline; if($0=="") {getline}; print; exit}' "$tmp/CHANGELOG.md")
if grep -Eq '^## \[Unreleased\]$' "$tmp/CHANGELOG.md" &&
   grep -Eq "^## \[1\.2\.3\] - ${today} — Did the things$" <<<"$first_after_unreleased"; then
  echo "PASS: empty [Unreleased] left above the new dated section"
else
  echo "FAIL: [Unreleased]/new-heading layout wrong; got:"; sed -n '1,12p' "$tmp/CHANGELOG.md"
  fail=1
fi

# The preamble and the older section are untouched.
if grep -q 'Preamble line that must be preserved.' "$tmp/CHANGELOG.md" &&
   grep -q '^## \[1.2.2\] - 2030-01-01 — Older release' "$tmp/CHANGELOG.md"; then
  echo "PASS: preamble and prior sections preserved"
else
  echo "FAIL: preamble or prior section lost"
  fail=1
fi

# The moved body is exactly the former [Unreleased] body, and extract agrees.
expected='### Added

- **Thing**: did a thing (#1).

### Fixed

- **Bug**: squashed it (#2).'
if out=$(bash "$extract" 1.2.3 "$tmp/CHANGELOG.md") && [ "$out" = "$expected" ]; then
  echo "PASS: extract 1.2.3 returns the moved body verbatim"
else
  echo "FAIL: extract 1.2.3 body mismatch; got:"; printf '%s\n' "${out-}"
  fail=1
fi

# extract --title reads the summary back out of the new heading.
if out=$(bash "$extract" --title 1.2.3 "$tmp/CHANGELOG.md") && [ "$out" = "Did the things" ]; then
  echo "PASS: extract --title 1.2.3 returns the summary"
else
  echo "FAIL: extract --title 1.2.3; got:"; printf '%s\n' "${out-}"
  fail=1
fi

# A leading 'v' on the version is accepted and stripped (fresh populated file).
cat > "$tmp/vprefix.md" <<'EOF'
# Changelog

## [Unreleased]

- Pending work.

## [1.2.2] - 2030-01-01 — Older release

- Older entry.
EOF
if bash "$cut" v1.2.4 "Another one" "$tmp/vprefix.md" >/dev/null &&
   grep -Eq "^## \[1\.2\.4\] - ${today} — Another one$" "$tmp/vprefix.md"; then
  echo "PASS: leading 'v' stripped from version"
else
  echo "FAIL: leading 'v' not handled"
  fail=1
fi

# --- Error: an empty [Unreleased] has nothing to release. ---
cat > "$tmp/empty.md" <<'EOF'
# Changelog

## [Unreleased]

## [1.0.0] - 2030-01-01 — First

- Entry.
EOF
if bash "$cut" 2.0.0 "Nope" "$tmp/empty.md" >/dev/null 2>&1; then
  echo "FAIL: cut with empty [Unreleased] exited 0"
  fail=1
else
  echo "PASS: cut with empty [Unreleased] exits non-zero"
fi

# --- Error: the target version section already exists. ---
cat > "$tmp/dup.md" <<'EOF'
# Changelog

## [Unreleased]

- Pending.

## [1.0.0] - 2030-01-01 — First

- Entry.
EOF
if bash "$cut" 1.0.0 "Dup" "$tmp/dup.md" >/dev/null 2>&1; then
  echo "FAIL: cut onto an existing version exited 0"
  fail=1
else
  echo "PASS: cut onto an existing version exits non-zero"
fi

# --- Error: a malformed version is rejected. ---
if bash "$cut" 1.2 "Bad" "$tmp/dup.md" >/dev/null 2>&1; then
  echo "FAIL: malformed version accepted"
  fail=1
else
  echo "PASS: malformed version rejected"
fi

# --- Unreleased as the final section still cuts cleanly. ---
cat > "$tmp/last.md" <<'EOF'
# Changelog

## [Unreleased]

### Added

- Only entry.
EOF
if bash "$cut" 0.1.0 "Last section" "$tmp/last.md" >/dev/null &&
   grep -Eq "^## \[0\.1\.0\] - ${today} — Last section$" "$tmp/last.md" &&
   out=$(bash "$extract" 0.1.0 "$tmp/last.md") && [ "$out" = '### Added

- Only entry.' ]; then
  echo "PASS: [Unreleased] as the final section cuts cleanly"
else
  echo "FAIL: final-section cut wrong; got:"; sed -n '1,12p' "$tmp/last.md"
  fail=1
fi

exit "$fail"
