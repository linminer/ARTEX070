-- Provenance for findings imported from another ARTEX instance's exported
-- "Vulnerability Findings Summary Report" (.md). Our ref_code is a GENERATED
-- column derived from the local id, so an imported finding necessarily gets a
-- new local reference; imported_from keeps the SOURCE instance's reference
-- (e.g. "ARTEX-F-000355") so re-importing the same file can skip findings that
-- were already brought in. Empty ('') for every finding created on this
-- instance, so existing rows and the normal creation paths are unaffected.
--
-- Idempotent (IF NOT EXISTS), matching the repo convention: the migration-replay
-- tests re-apply older migrations over an already-migrated schema.
ALTER TABLE findings
	ADD COLUMN IF NOT EXISTS imported_from TEXT NOT NULL DEFAULT '';

-- Dedup looks up a non-empty source reference; a partial index keeps it off the
-- overwhelming majority of rows (locally-created findings, imported_from = '').
CREATE INDEX IF NOT EXISTS idx_findings_imported_from
	ON findings (imported_from) WHERE imported_from <> '';
