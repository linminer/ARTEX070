#!/usr/bin/env bash
#
# biome-ratchet.sh — fail only on NET-NEW Biome diagnostics.
#
# The web tree carries a large body of pre-existing Biome diagnostics (lint
# warnings/infos, formatting, import ordering). A plain `biome ci .` can never
# pass while that debt stands, so the lint gate was merged through red and real
# regressions hid in the noise.
#
# This script makes the gate trustworthy WITHOUT touching the debt: it runs
# Biome on the merge base and on the working tree, counts diagnostics per
# (file, rule), and fails only when a (file, rule) pair gained diagnostics —
# i.e. a change ADDED them. Pre-existing diagnostics on untouched lines, and on
# files a change merely edits, are never reported.
#
# Biome 2.5.1 has `--changed --since=<ref>`, but that filters by FILE: a changed
# file still reports its pre-existing debt on untouched lines, so it cannot
# express "net-new" at diagnostic granularity. Hence this per-(file,rule) diff.
#
# Usage: scripts/biome-ratchet.sh [BASE_REF]
#   BASE_REF defaults to origin/main. The comparison point is
#   `git merge-base BASE_REF HEAD` when that can be computed, else BASE_REF.
#
# Exit codes: 0 = no net-new diagnostics; 1 = net-new diagnostics found;
#             2 = could not run the comparison (infrastructure error).
#
# Known limitation: a file RENAME is seen as the old path losing all diagnostics
# and the new path gaining them, so debt carried across a rename is reported as
# net-new. Fix the diagnostics, or split the rename from unrelated edits.
set -euo pipefail

base_ref="${1:-origin/main}"

repo_root="$(git rev-parse --show-toplevel)"
biome_bin="$repo_root/web/node_modules/.bin/biome"
if [ ! -x "$biome_bin" ]; then
  echo "biome-ratchet: biome binary not found at $biome_bin (run 'npm ci' in web/ first)" >&2
  exit 2
fi

# Resolve the comparison commit. A shallow checkout may lack the merge base, so
# fall back to the base ref itself.
if base_sha="$(git merge-base "$base_ref" HEAD 2>/dev/null)"; then
  :
else
  base_sha="$base_ref"
fi
echo "biome-ratchet: comparing HEAD against $base_ref ($base_sha)"

work_dir="$(mktemp -d)"
base_wt="$(mktemp -d)"
cleanup() {
  git worktree remove --force "$base_wt" >/dev/null 2>&1 || true
  rm -rf "$work_dir" "$base_wt"
}
trap cleanup EXIT

head_json="$work_dir/head.json"
base_json="$work_dir/base.json"
diff_js="$work_dir/diff.mjs"

run_biome() {
  # $1 = web directory to lint, $2 = output file. `biome ci` exits non-zero when
  # it finds diagnostics; that is expected, so the exit status is ignored and
  # the JSON is validated by the diff step instead.
  ( cd "$1" && "$biome_bin" ci . \
      --reporter=json --colors=off --max-diagnostics=none ) >"$2" 2>/dev/null || true
}

echo "biome-ratchet: linting working tree..."
run_biome "$repo_root/web" "$head_json"

echo "biome-ratchet: linting base..."
git worktree add --detach "$base_wt" "$base_sha" >/dev/null 2>&1
# Give the base the SAME type information as HEAD before linting it.
#
# Several enabled Biome rules are type-aware (e.g.
# lint/suspicious/noUnnecessaryConditions and the nursery promise rules
# noFloatingPromises / noMisusedPromises): they only fire when imported symbols
# resolve to real types, which requires web/node_modules to be present. A
# freshly-added `git worktree` has no node_modules, so on the base side those
# rules silently report ZERO while the HEAD run — which has node_modules —
# reports the true count. The ratchet then saw the difference as net-new and
# flagged pre-existing, type-aware diagnostics as phantom regressions on files
# the change never touched (reproduced as a constant "+2
# noUnnecessaryConditions" on coverage-graph-tab.tsx). That is a determinism
# bug in the comparison, not a real regression.
#
# Reuse the repo's already-installed node_modules (guaranteed to exist: the
# biome_bin check above requires it) so both sides analyse with equal type
# information. Dependency versions are pinned by the lockfile and almost never
# differ within a single PR, so sharing them is safe; the alternative of a full
# `npm ci` in the base worktree would be far slower for no practical gain.
if [ ! -e "$base_wt/web/node_modules" ]; then
  ln -s "$repo_root/web/node_modules" "$base_wt/web/node_modules"
fi
run_biome "$base_wt/web" "$base_json"

cat >"$diff_js" <<'NODE'
import { readFileSync } from "node:fs";

function counts(file) {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch (err) {
    console.error(`biome-ratchet: could not parse Biome JSON from ${file}: ${err.message}`);
    process.exit(2);
  }
  if (!parsed || typeof parsed.summary !== "object" || !Array.isArray(parsed.diagnostics)) {
    console.error(`biome-ratchet: Biome produced no usable report in ${file} (did it crash?)`);
    process.exit(2);
  }
  const map = new Map();
  for (const d of parsed.diagnostics) {
    const path = (d.location && d.location.path) || "(global)";
    const rule = d.category || "(unknown)";
    const key = `${path}\u0000${rule}`;
    map.set(key, (map.get(key) || 0) + 1);
  }
  return map;
}

const [baseFile, headFile] = process.argv.slice(2);
const base = counts(baseFile);
const head = counts(headFile);

const regressions = [];
for (const [key, headCount] of head) {
  const baseCount = base.get(key) || 0;
  if (headCount > baseCount) {
    const [path, rule] = key.split("\u0000");
    regressions.push({ path, rule, added: headCount - baseCount, baseCount, headCount });
  }
}

if (regressions.length === 0) {
  console.log("biome-ratchet: no net-new Biome diagnostics. ✓");
  process.exit(0);
}

regressions.sort((a, b) => a.path.localeCompare(b.path) || a.rule.localeCompare(b.rule));
let total = 0;
console.error("");
console.error("biome-ratchet: this change introduces net-new Biome diagnostics:");
console.error("");
for (const r of regressions) {
  total += r.added;
  console.error(`  ${r.path}`);
  console.error(`    ${r.rule}: +${r.added} (base ${r.baseCount} -> head ${r.headCount})`);
}
console.error("");
console.error(`biome-ratchet: ${total} net-new diagnostic(s) across ${regressions.length} (file, rule) pair(s).`);
console.error('Fix them, or run `npx biome check --write <file>` in web/ for the files you changed.');
console.error("Pre-existing diagnostics are not reported here and do not need to be fixed.");
process.exit(1);
NODE

node "$diff_js" "$base_json" "$head_json"
