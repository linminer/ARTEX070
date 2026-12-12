-- Stable human-readable reference code per finding for downstream linkage,
-- e.g. ARTEX-F-000123. A STORED generated column derived from the serial id:
-- it auto-backfills every existing row on ALTER (no UPDATE needed), is immutable
-- and unique per finding, and keeps the numeric id as the internal PK/FK.
-- db.FindingRefCode mirrors the format in Go for paths that hold only the id.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ref_code TEXT GENERATED ALWAYS AS ('ARTEX-F-' || lpad(id::text, 6, '0')) STORED;
CREATE INDEX IF NOT EXISTS idx_findings_ref_code ON findings (ref_code);
