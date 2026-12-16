-- Cross-task finding dedup: a durable pointer from a finding marked
-- status='duplicate' to its canonical (kept) finding.
--
-- The dedup pass (db.DedupeFindings) groups active findings that share a
-- normalized vulnclass + identical asset set across tasks, keeps the earliest
-- as canonical, and marks the rest status='duplicate' with duplicate_of set to
-- the canonical finding's id. The column is informational/navigational — the
-- authoritative "is this a duplicate" signal stays findings.status. Reverting a
-- finding out of 'duplicate' via the normal triage controls leaves duplicate_of
-- behind harmlessly (it is only read for the "duplicate of ARTEX-F-xxxxxx" link
-- on findings whose status is actually 'duplicate').
--
-- ON DELETE SET NULL: deleting the canonical finding must not orphan or cascade
-- into its duplicates — they simply lose the back-pointer.
ALTER TABLE findings
	ADD COLUMN IF NOT EXISTS duplicate_of bigint REFERENCES findings(id) ON DELETE SET NULL;

-- Small partial index: only the handful of rows that actually point somewhere
-- are indexed, for the reverse lookup ("what collapsed into this finding").
CREATE INDEX IF NOT EXISTS idx_findings_duplicate_of
	ON findings (duplicate_of)
	WHERE duplicate_of IS NOT NULL;
