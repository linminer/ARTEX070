# Root-cause clustering — design

**Status:** Design (2026-12-21). Unimplemented.
**Depends on:** the existing mechanical dedup (`db.DedupeFindings` + `findings.duplicate_of`, migration 0040), the `inferLLMChains` LLM-judge seam, and — as an optional signal — the adjudicated graph from [edge-adjudicator-design.md](edge-adjudicator-design.md).

> Examples below are deliberately abstract (vuln classes, not client specifics). Do not add a named target's hosts, finding IDs, or exploit mechanics to this document.

## The problem

A mature corpus can hold on the order of a thousand findings, but a single engagement is usually a few dozen root causes exploded across endpoints. A representative case: one broken URL-signature design surfaces as *dozens* of separate findings — one per endpoint the flawed scheme is exposed on. Those findings span **different assets and endpoints**, so the existing mechanical dedup (`DedupeFindings`, which groups by normalized `vulnclass` + **identical asset set**) cannot collapse them. A human reviewer reads the full list; they should read a few dozen root causes, each with its blast radius.

This is a signal problem, and signal-from-volume is exactly what an LLM does well.

## Goal

An LLM clustering pass that groups findings sharing a **root cause** — the same underlying defect, regardless of which endpoint or asset it manifests on — and synthesizes a parent **root-cause finding**: a title, the shared defect statement, the member list, aggregate blast radius, and a single remediation. The members remain intact and navigable; the parent becomes the unit a decision-maker reads and acts on.

## Design principles

1. **Superset of mechanical dedup, not a replacement.** `DedupeFindings`' exact-match `duplicate_of` stays — it's cheap and safe. Clustering is the semantic layer *above* it; a cluster may contain findings the dedup already linked as duplicates.
2. **Non-destructive and advisory.** Unlike dedup (which sets `status='duplicate'`), clustering **never** changes a member's status, verdict, or lifecycle. A cluster is an overlay grouping plus synthesized narrative. Operators confirm, split, or dismiss clusters. This matches the credential-dependency work's "suggest only, no auto-cascade" ethos.
3. **Root cause, not surface similarity.** Cluster by the shared underlying defect (one forgeable signing key), not by `vulnclass` string overlap. The clusterer reads each finding's root-cause/evidence sections, not just its name.
4. **Consume the adjudicated graph.** Findings densely connected by *confirmed* edges, or sharing a *confirmed* credential source, are strong co-cluster signals. Optional input — clustering degrades gracefully to evidence/vulnclass similarity when the edge adjudicator hasn't run.
5. **Per-engagement scope.** Cluster within a company/engagement; never cross-cluster unrelated clients. Opt-in `root_cause_clustering_enabled`, default-off.

## Schema

New migration `00NN_finding_clusters.sql`:

```sql
CREATE TABLE IF NOT EXISTS finding_clusters (
    id                 BIGSERIAL PRIMARY KEY,
    company_id         BIGINT REFERENCES companies(id) ON DELETE CASCADE,
    title              TEXT NOT NULL,
    root_cause         TEXT NOT NULL,          -- the shared underlying defect
    synthesized_report TEXT,                   -- aggregate narrative + single remediation
    severity           TEXT,
    blast_radius       JSONB,                  -- endpoints/assets/data classes touched
    status             TEXT NOT NULL DEFAULT 'proposed'
                            CHECK (status IN ('proposed','confirmed','dismissed')),
    model              TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS finding_cluster_members (
    cluster_id  BIGINT NOT NULL REFERENCES finding_clusters(id) ON DELETE CASCADE,
    finding_id  BIGINT NOT NULL REFERENCES findings(id)         ON DELETE CASCADE,
    role        TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('canonical','member')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (cluster_id, finding_id)
);
-- A finding belongs to at most one active (non-dismissed) cluster.
CREATE UNIQUE INDEX IF NOT EXISTS uq_fcm_finding_active
    ON finding_cluster_members (finding_id);
```

> *Why a table, not a `root_cause_of` self-pointer like `duplicate_of`:* a cluster carries synthesized content (title, root-cause statement, aggregate narrative, blast radius) that a bare pointer can't hold, and it is one-to-many with its own confirm/dismiss lifecycle.

## Phasing

- **Phase A — storage & candidates.** Migration + `db/finding_clusters.go` (`SaveClusters` idempotent; `ClustersForCompany`; `ClusterMembers`) + `ClusterCandidates(companyID, limit)` — a digest of active, verified findings (`id`, `vulnclass`, `name`, root-cause/evidence excerpt, asset set), scoped per company, capped.
- **Phase B — the clusterer.** DB-half `BuildClusterPrompt` (the candidate digest, plus adjudicated edges when present) + `ParseClusterProposals`; server-half `runFindingClusterer` (extracted, no persist) + `clusterFindings` handler (`POST /api/exploration/findings/cluster`, authenticated, 120 s) returning `{clusters, members, candidates, model, stop_reason}`; opt-in `root_cause_clustering_enabled`. Mirrors `inferLLMChains`.
- **Phase C — synthesis & export (the deliverable).** Per cluster, synthesize the root-cause statement, aggregate blast radius, and single remediation grounded in the members' evidence. Extend the findings-summary export (`report/findings.go`) to group by cluster — the root-cause report. This is where the signal win becomes the client-facing artifact.
- **Phase D (deferred) — UI.** A Clusters view; a cluster badge on each finding's detail; confirm/split/dismiss controls. API-first, like `inferLLMChains`.

## Interface with the edge adjudicator

Both features are evidence-reading LLM judges on the `inferLLMChains` seam, so they share a **proof-assembly helper** (finding → evidence + proof-traffic digest; the verifier's read path). The edge adjudicator ships **first** as the foundation; the clusterer prefers *confirmed* edges as a co-cluster signal and falls back to evidence/vulnclass similarity where the graph is un-adjudicated. Each is independently shippable.

## Verification

- throwaway-pg db tests: candidate digest, idempotent `SaveClusters`, the one-active-cluster-per-finding constraint, member roles.
- prompt marker tests (no DB).
- Validate on a real engagement corpus with an operator-supplied oracle: a family of findings that all stem from one flawed scheme (e.g. a forgeable URL-signature design exposed on many endpoints) should collapse into **one** root-cause cluster, while unrelated credential or session-handoff findings stay in separate clusters.
