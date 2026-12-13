-- How a retest verdict was reached: 'agentic' (the LLM retester ran) or 'replay'
-- (the cheap byte-replay tier confirmed reproduction and sealed it). Lets the UI
-- and metrics tell a fast replay-confirmed reproduction from a full agent run.
-- Existing rows backfill to 'agentic'. Values are validated in Go (no CHECK,
-- matching the other disposition columns) so a future kind needs no migration.
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'agentic';
