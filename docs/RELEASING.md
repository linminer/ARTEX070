# Releasing

ARTEX ships **tag-driven releases**: pushing an annotated `v*` git tag triggers
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which builds
the five-platform binaries, container images, SBOM and provenance attestations,
and publishes the GitHub Release. There is no manual `gh release create`.

## How versioning works

- **The annotated git tag is the source of truth.** There is no version file in
  the repo. The build stamps the binary from `git describe --tags --always --dirty`
  (see [`build.sh`](../build.sh), [`install.sh`](../install.sh),
  [`update.sh`](../update.sh), [`scripts/dev-compose.sh`](../scripts/dev-compose.sh)),
  and the in-app version badge comes from that same stamp. Tag `vX.Y.Z` → the
  binary and the badge read `X.Y.Z`; an untagged build reads `X.Y.Z-<n>-g<sha>`
  or `dev`.
- **The `0.13.x` line is permanent.** `13` is the fixed line by the owner's
  choice; cut every future release as `0.13.<next>` — do **not** bump to `0.14`
  or `1.0`.

## CHANGELOG conventions

`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/):
unreleased work accumulates under `## [Unreleased]` in `### Added` / `### Changed`
/ `### Fixed` subsections, and cutting a release moves that block into a dated
version heading.

**Title summary (the `— summary` convention).** A version heading may carry a
short summary after an **em-dash**:

```
## [0.13.2] - 2026-12-15 — Smarter retest verdicts & labeled releases
```

The release workflow reads this suffix via
[`scripts/extract-changelog-section.sh --title`](../scripts/extract-changelog-section.sh)
and titles the GitHub Release `v0.13.2 — Smarter retest verdicts & labeled releases`.
Omit the suffix and the release is titled with the bare tag. The release **body**
comes from the same script (without `--title`): the section's body, verbatim.

Note the separators are not interchangeable: the date uses a single-hyphen
` - `, the summary an em-dash ` — ` (a ` -- ` double-hyphen is also accepted).

> Keep `[Unreleased]` current as changes merge. A fix that lands with no
> changelog entry has to be reconstructed at cut time — write the entry in the
> same PR as the change.

## When to cut a release

**Decouple merging from releasing.** Merging a PR does not require cutting a
release. Let `[Unreleased]` accumulate across several merges and cut a tag only
when you actually want to **deploy or announce** a batch — not once per PR.

Because the `0.13.x` line is permanent, the patch number is the only version
lever, so a reflexive cut-per-change makes it climb fast and turns each number
into noise (a one-line fix and a whole feature look identical). Batching keeps
the number meaningful: each release bundles a themed set and gets a
`— <summary>` title (see [CHANGELOG conventions](#changelog-conventions)) that
says what the batch is.

**There is no cost to waiting.** Local and CI builds stamp their version from
`git describe`, so the newest commit is always testable as `X.Y.Z-<n>-g<sha>`
without a tag. Tags exist only to trigger the published `release.yml` artifact —
reserve them for moments that ship something, and test freely in between off the
untagged build.

Rules of thumb for when to cut:

- You are about to **deploy** to a real environment and want a clean tag for it.
- `[Unreleased]` has grown to a **handful of user-visible items** that belong
  together, and nothing in flight needs to land in the same batch.
- You want to **announce** a change (or set of changes) to operators.

If none of those is true, leave it in `[Unreleased]`; the next cut will pick it
up.

## Cutting a release

### 1. Rewrite the CHANGELOG

Use [`scripts/cut-release.sh`](../scripts/cut-release.sh), which moves the current
`[Unreleased]` body into a new `## [X.Y.Z] - <today> — <summary>` section and
leaves a fresh, empty `[Unreleased]`. It edits `CHANGELOG.md` only — it does not
commit, tag, push, or open a PR — and prints the follow-up commands.

```bash
scripts/cut-release.sh 0.13.3 "Short summary of the release"
```

(You can do this edit by hand instead; the script just makes it mechanical and
keeps the formatting the extractor expects.)

### 2. Open the release PR

Review the diff, then open a PR titled `chore(release): cut X.Y.Z`. The human
reviewer merges it — **do not self-merge.**

```bash
git switch -c chore/release-cut-0.13.3
git add CHANGELOG.md
git commit -m 'chore(release): cut 0.13.3'
git push -u origin chore/release-cut-0.13.3
gh pr create --title 'chore(release): cut 0.13.3' \
  --body 'Cut v0.13.3 from CHANGELOG [Unreleased].'
```

### 3. Tag the merge commit and push the tag

After the PR merges, create an **annotated** tag on the **merge commit** on
`main` and push it. Pushing the tag is what triggers `release.yml`.

```bash
git switch main && git pull
git tag -a v0.13.3 -m 'v0.13.3 — Short summary of the release' <merge-commit>
git push origin v0.13.3
```

Use the actual merge-commit SHA (`git log --oneline -1 main`). The tag message
is for humans; the Release title and body come from `CHANGELOG.md`, not from it.

> **Do not run `gh release create`.** The workflow owns publishing. A manual
> release would collide with the tag-triggered one.

## Verifying the published release

After pushing the tag:

1. Watch the run: `gh run watch` (or `gh run list --workflow release.yml`).
   CI also cross-compiles the darwin/windows targets on every PR, so a release
   should not be the first time a platform build is attempted.
2. Confirm the Release: `gh release view v0.13.3` — the title should read
   `v0.13.3 — <summary>` (or the bare tag if you omitted the summary), the body
   should match the CHANGELOG section, and the assets should include the five
   platform zips, `SHA256SUMS`, and `artex-v0.13.3.cdx.json` (the SBOM).
3. Confirm the images pulled anonymously — the workflow's `sandbox-images` job
   fails the run if `ghcr.io/<owner>/artex-runner:v0.13.3` (and worker,
   egress-proxy) cannot be pulled without auth. If that step fails, set the
   package visibility to Public and re-run.

## Dry run

`release.yml` also runs on `workflow_dispatch`: it builds the binaries, SBOM,
attestations and images as workflow artifacts but does **not** create the Release
or push images (both are gated on `github.event_name == 'push'`). Use it to
rehearse a build without cutting anything.
