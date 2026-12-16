# Provenance & verification

ARTEX is an autonomous offensive-security tool, so "trust me, it's safe" is not good enough:
every claim on this page is meant to be **checked**, not taken on faith. This document records
where ARTEX070 comes from, exactly what it changes relative to upstream, and how to verify that a
release you downloaded is the audited code and nothing else.

## Heritage — where ARTEX070 comes from

ARTEX070 is a fork of [**BaaRai/ARTEX**](https://github.com/BaaRai/ARTEX). The project began from
upstream **v0.7.0** — the first release that ran cleanly for this maintainer — which is where the
`070` in the name comes from. It is not a from-scratch rewrite and it does not hide its lineage:
upstream remains the origin of the core engine, and this fork credits it.

Since then the fork has tracked upstream and carried its own work on top. The **current divergence
point** (the latest commit this fork and upstream share) is:

```
6581f8045ab010af8acbf04a80db86e78befba0b
git describe --tags:  v0.7.1-778-g6581f804   (2026-12-11, upstream BaaRai/ARTEX)
```

Everything after that commit on this fork's `main` is ARTEX070's own work.

## What this fork changes vs upstream

Measured from the divergence point above to the fork's `main`:

| | |
|---|---|
| Files changed | **252** |
| Lines added / removed | **+28,385 / −1,959** |
| New third-party dependencies | **0** (no new Go modules, no new npm runtime packages) |
| New outbound network destinations | **0** hardcoded — see the [security review](security-audit-backdoor-exfil-2026-12-16.md) |

The fork's own changes are feature and hardening work — retests, finding dedup and auto-archive,
exposure categorisation, RBAC/role separation, Microsoft Entra SSO, the recording-proxy and
evidence pipeline, and the privilege-separated sandbox described in
[`SANDBOX.md`](SANDBOX.md) — plus CI/supply-chain hardening (shellcheck gate, signed PostgreSQL
apt repo, SBOM + provenance on releases). No upstream security control was removed, and no
previously-ignored secret was committed.

### Reproduce the diff yourself

You do not have to trust the numbers above. With both remotes configured
(`origin` = this fork, `upstream` = `https://github.com/BaaRai/ARTEX`):

```bash
git remote add upstream https://github.com/BaaRai/ARTEX.git   # if not already present
git fetch origin upstream

# The divergence point (merge-base) and what it corresponds to upstream:
MB=$(git merge-base origin/main upstream/main)
git describe --tags "$MB"

# Everything this fork changed on top of upstream:
git diff --shortstat "$MB" origin/main
git diff --name-only "$MB" origin/main

# Dependency delta — should show no new third-party requires:
git diff "$MB" origin/main -- go.mod go.sum web/package.json web/package-lock.json
```

## Dependencies: no new third-party code

The fork adds **no new runtime dependencies** on top of upstream. `go.mod` gains no new direct or
indirect requires attributable to the fork, and `web/package.json` gains no new runtime package
(the only addition is a local test script). Because the binary is one static Go build with the
Next.js UI embedded via `go:embed`, the shipped supply chain is exactly what `go.mod`/`go.sum` and
the frontend lockfile pin — and the release **SBOM** (below) enumerates it.

A vulnerability scan (`govulncheck`) of the tree reports findings only in the Go standard library,
resolved by building on a current Go toolchain; no advisory applies to a package the project
itself imports.

## Security review

A detailed, independent-style review of this codebase for **backdoors, data exfiltration, and
application-security flaws** — covering the agent sandbox and egress controls, dependencies and
supply chain, authentication / SSO / RBAC, and prompt-injection containment — is published in the
repository:

> [docs/security-audit-backdoor-exfil-2026-12-16.md](security-audit-backdoor-exfil-2026-12-16.md)

It is a point-in-time review of a specific commit, not a third-party certification, and it states
its own scope and residual-risk limitations. Read it as evidence to check, not as a guarantee.

## Verifying a release you downloaded

Published releases (`v0.13.x`) are built only by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) from a pushed tag — never by a
manual upload — and ship with checksums, a Sigstore-signed build-provenance attestation, and an
SBOM. Each release includes the five platform zips, `SHA256SUMS`, and `artex-v<version>.cdx.json`
(CycloneDX SBOM).

**1. Checksums.** From the directory holding the downloaded zips and `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS
```

**2. Build provenance (who built it, from which commit).** The release workflow signs an SLSA
build-provenance attestation for every zip with Sigstore and stores it on the repository. Verify it
binds the artifact to this repo's workflow (needs the GitHub CLI):

```bash
gh attestation verify artex-0.13.8-linux-amd64.zip --repo linminer/ARTEX070
```

A pass proves the zip was produced by `linminer/ARTEX070`'s release workflow from a specific commit
— a locally-built or tampered binary will not verify.

**3. SBOM (what's inside).** `artex-v0.13.8.cdx.json` is a CycloneDX bill of materials of the Go
modules and npm packages in the shipped binary; inspect or scan it:

```bash
jq '.components[].purl' artex-v0.13.8.cdx.json       # list every component
# or feed it to your scanner of choice, e.g. grype sbom:artex-v0.13.8.cdx.json
```

**4. Container images.** The runner, worker and egress-proxy images are built with provenance and
SBOM attestations and are pullable anonymously. Verify an image the same way:

```bash
gh attestation verify oci://ghcr.io/linminer/artex-runner:v0.13.8 --repo linminer/ARTEX070
docker buildx imagetools inspect ghcr.io/linminer/artex-runner:v0.13.8 --format '{{ json .Provenance }}'
```

## Building from source

The most direct way to trust the binary is to build it yourself from a tag and compare — the build
stamps its version from `git describe`, so a clean tagged checkout reproduces the release version
string. See [`INSTALL.md`](../INSTALL.md) and [`RELEASING.md`](RELEASING.md) for the build and
release mechanics.

---

*Reporting a security issue? See [`SECURITY.md`](../SECURITY.md) — reports go to this fork's private
advisory form, not upstream.*
