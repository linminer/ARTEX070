#!/usr/bin/env bash
# Thin docker compose wrapper that stamps ARTEX_VERSION / ARTEX_REVISION from git
# before delegating, so a local build embeds the real version even though
# .dockerignore hides .git from the build context.
#
# Without it, a direct `docker compose build artex` bakes in ARTEX_VERSION=dev
# (or whatever stale value is pinned in .env), which is why a locally built
# console can report e.g. "0.9.0-dirty" after main has moved on. install.sh and
# update.sh already stamp .env for the full install / upgrade flow; this covers
# the quick iterative "rebuild one service" dev loop they don't run.
#
# A value already exported in the environment is respected (so CI / release,
# which set ARTEX_VERSION themselves, are unaffected). Shell env wins over .env
# in compose, so the git-derived value here overrides a stale .env pin.
#
# Usage:
#   scripts/dev-compose.sh build artex
#   scripts/dev-compose.sh up -d artex
#   scripts/dev-compose.sh build artex && scripts/dev-compose.sh up -d artex
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  export ARTEX_VERSION="${ARTEX_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || git rev-parse --short HEAD)}"
  export ARTEX_REVISION="${ARTEX_REVISION:-$(git rev-parse HEAD 2>/dev/null || true)}"
  echo "dev-compose: ARTEX_VERSION=${ARTEX_VERSION} ARTEX_REVISION=${ARTEX_REVISION:0:12}" >&2
else
  echo "dev-compose: not a git working copy; leaving ARTEX_VERSION/ARTEX_REVISION as-is" >&2
fi

exec docker compose "$@"
