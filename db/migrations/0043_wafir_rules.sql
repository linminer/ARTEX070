-- WAFIR rules (slice 1): a portable, signed WAF detection rule synthesized from a
-- proven, representable finding — the "proven exploit -> portable WAF rule" artifact.
--
-- The authoritative artifact is the signed WAFIR 0.1 JSON document, stored verbatim
-- in `document`; its signature covers the whole canonical document, so the document
-- is never mutated in place. The scalar columns are a denormalized projection for
-- listing/filtering and lifecycle bookkeeping (retirement lives here, not in the
-- signed document). `id` is wafir.DeriveID — sha256 over the rule's {detection,
-- source} identity — so re-synthesizing the same detection from the same proof is
-- idempotent (ON CONFLICT (id)).
--
-- One LIVE (non-retired) rule per finding: a re-synthesis replaces the finding's
-- current rule rather than accumulating. Retired rows are kept for history, so the
-- uniqueness is enforced only over non-retired rows. The finding FK cascades: a
-- deleted finding drops its rules (a WAF rule for a gone finding is meaningless).
CREATE TABLE IF NOT EXISTS wafir_rules (
    id                        TEXT PRIMARY KEY,
    finding_id                BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    class                     TEXT NOT NULL DEFAULT '',
    status                    TEXT NOT NULL DEFAULT 'candidate',
    validated                 BOOLEAN NOT NULL DEFAULT false,
    traffic_hash              TEXT NOT NULL DEFAULT '',
    model                     TEXT NOT NULL DEFAULT '',
    document                  JSONB NOT NULL,
    retired_by_remediation_of TEXT NOT NULL DEFAULT '',
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at                TIMESTAMPTZ
);

-- At most one live rule per finding (partial: retired rows are exempt).
CREATE UNIQUE INDEX IF NOT EXISTS uq_wafir_rules_live_finding
    ON wafir_rules (finding_id) WHERE retired_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_wafir_rules_finding ON wafir_rules (finding_id);
CREATE INDEX IF NOT EXISTS idx_wafir_rules_status ON wafir_rules (status);
