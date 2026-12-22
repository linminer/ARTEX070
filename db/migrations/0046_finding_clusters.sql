-- Root-cause clustering: group findings that share one underlying defect.
--
-- A mature corpus holds ~1000 findings but an engagement is usually a few dozen root
-- causes exploded across endpoints — one flawed URL-signature scheme surfaces as dozens
-- of separate findings, one per endpoint. Those span DIFFERENT assets, so the mechanical
-- dedup (DedupeFindings, which groups by vulnclass + IDENTICAL asset set, migration 0040)
-- cannot collapse them. A cluster is the semantic layer ABOVE dedup: an LLM groups the
-- findings by shared root cause and synthesizes a parent root-cause finding (title, the
-- shared defect, aggregate blast radius, one remediation).
--
-- NON-DESTRUCTIVE and advisory (unlike dedup, which sets status='duplicate'): a cluster
-- NEVER changes a member's status, verdict, or lifecycle. It is an overlay grouping plus
-- synthesized narrative that an operator confirms, splits, or dismisses — the same
-- "suggest only, no auto-cascade" ethos as the credential-dependency work.
--
-- A table, not a `root_cause_of` self-pointer like duplicate_of, because a cluster carries
-- synthesized content a bare pointer can't hold and has its own confirm/dismiss lifecycle.
CREATE TABLE IF NOT EXISTS finding_clusters (
    id                 BIGSERIAL PRIMARY KEY,
    company_id         BIGINT REFERENCES companies(id) ON DELETE CASCADE,  -- NULL = instance-wide (no company scope)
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
-- A finding belongs to at most one cluster: the membership row is removed (FK cascade)
-- when its cluster is dismissed/deleted, which frees the finding to be re-clustered.
CREATE UNIQUE INDEX IF NOT EXISTS uq_fcm_finding_active
    ON finding_cluster_members (finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_clusters_company ON finding_clusters (company_id);
