-- Evidence-grounded edge adjudication: an overlay verdict on a finding_links edge.
--
-- The causal graph (finding_links) is overwhelmingly source='inferred' /
-- 'inferred_llm' at confidence 0.3-0.4 — keyword/category heuristics, never checked
-- against the actual proof of either endpoint. An ADJUDICATION is a low-authority
-- LLM judge's verdict after reading both endpoints' proof: does A's demonstrated
-- outcome actually supply a precondition B's exploit consumed?
--
--   confirmed — the proof bridges the two; upgrade confidence (cite the bridge).
--   refuted   — no such dependency (unrelated mechanisms); consumers exclude it.
--   revised   — the dependency is real but the KIND was wrong; change it.
--
-- This is an OVERLAY, never destructive: the raw inferred edge is never deleted or
-- mutated, so an operator always sees "the heuristic asserted X at 0.4; the judge
-- refuted it, here's why." One row per adjudication (latest wins; history retained
-- for audit — idx below is (link, id DESC) so "latest" is a cheap top-1). The FK
-- cascades: dropping the edge drops its adjudications.
--
-- adjudicated_kind is NULL unless the verdict changed the kind (a 'revised' edge);
-- adjudicated_confidence is the judge's calibrated belief, validated 0..1 server-side.
-- cited_evidence holds the request/response/control refs the judge leaned on.
CREATE TABLE IF NOT EXISTS finding_link_adjudication (
    id                     BIGSERIAL PRIMARY KEY,
    finding_link_id        BIGINT NOT NULL REFERENCES finding_links(id) ON DELETE CASCADE,
    verdict                TEXT   NOT NULL CHECK (verdict IN ('confirmed','refuted','revised')),
    adjudicated_confidence DOUBLE PRECISION,  -- nullable; 0..1 when set, validated server-side
    adjudicated_kind       TEXT CHECK (adjudicated_kind IS NULL
                                       OR adjudicated_kind IN ('enables','pivots_to','escalates')),
    rationale              TEXT   NOT NULL,    -- cites the bridging (or missing) evidence
    cited_evidence         JSONB,              -- request/response/control refs the judge leaned on
    model                  TEXT,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_fla_link ON finding_link_adjudication (finding_link_id, id DESC);
