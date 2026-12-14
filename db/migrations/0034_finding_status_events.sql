-- Append-only log of finding disposition-status transitions, so the Reporting
-- page can reconstruct discovered / resolved / backlog counts over time and
-- compute MTTR. Forward-only: history before this migration is not backfilled
-- (no reliable prior source), so series are exact only from deploy onward.
--
-- One row per real status change. The initial 'pending' creation event is
-- recorded from AddFinding (from_status NULL); every later change is recorded
-- inside SetFindingStatusTx, the single chokepoint all status-changing paths
-- share (manual triage, bulk triage, and the retest "fixed" auto-transition).
-- Idempotent re-sets (from == to) are not recorded, matching push-event semantics.
CREATE TABLE IF NOT EXISTS finding_status_events (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    from_status TEXT,                -- NULL on the initial creation event
    to_status   TEXT NOT NULL,
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_status_events_finding ON finding_status_events(finding_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_finding_status_events_changed_at ON finding_status_events(changed_at);
