-- Attack-path chaining (slice 1): curated causal edges between findings.
--
-- The exploration DAG (exploration_edges) records what the AGENT EXPLORED; this
-- table records the asserted CAUSAL kill-chain — "finding A enabled finding B"
-- (or "finding A gave access to asset C"). That is new, curated data, not a
-- reinterpretation of the exploration graph, so it lives in its own table.
--
-- Each row is one directed edge from a finding to another finding XOR an asset.
-- source says who asserted it (agent | inferred | operator); confidence is
-- optional. FKs cascade: deleting either endpoint drops the link (a link to a
-- gone finding/asset is meaningless), matching finding_status_events / bindings.
CREATE TABLE IF NOT EXISTS finding_links (
    id              BIGSERIAL PRIMARY KEY,
    from_finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    to_finding_id   BIGINT     REFERENCES findings(id) ON DELETE CASCADE,
    to_asset_id     BIGINT     REFERENCES assets(id)   ON DELETE CASCADE,
    kind            TEXT NOT NULL DEFAULT 'enables' CHECK (kind IN ('enables','pivots_to','escalates')),
    confidence      DOUBLE PRECISION,  -- nullable; 0..1 when set, validated server-side
    source          TEXT NOT NULL DEFAULT 'agent' CHECK (source IN ('agent','inferred','operator')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- exactly one target: another finding OR an asset, never both, never neither.
    CONSTRAINT finding_links_one_target CHECK ((to_finding_id IS NOT NULL) <> (to_asset_id IS NOT NULL)),
    -- a finding cannot enable itself.
    CONSTRAINT finding_links_no_self CHECK (to_finding_id IS NULL OR to_finding_id <> from_finding_id)
);
-- Idempotency on the (from, target, kind) triple. COALESCE(...,0) folds the
-- finding-XOR-asset target into one key so a plain unique index can enforce it
-- (NULLs do not collapse in a multi-column UNIQUE), and lets the store upsert on
-- one conflict target regardless of which kind of target it is.
CREATE UNIQUE INDEX IF NOT EXISTS uq_finding_links_edge
    ON finding_links (from_finding_id, COALESCE(to_finding_id, 0), COALESCE(to_asset_id, 0), kind);
CREATE INDEX IF NOT EXISTS idx_finding_links_from ON finding_links (from_finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_links_to_finding ON finding_links (to_finding_id) WHERE to_finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_finding_links_to_asset ON finding_links (to_asset_id) WHERE to_asset_id IS NOT NULL;
