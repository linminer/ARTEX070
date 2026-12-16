-- Per-finding "affected party": whose asset/secret the finding concerns.
-- self     = a First Advantage-owned asset/secret
-- external = a customer's or an outside vendor's (found via GitHub/OSINT, etc.)
-- unknown  = not yet classified (default)
--
-- Needed because the GitHub/OSINT exposure findings frequently concern customers
-- or third parties, not FADV, and the company model can't carry the signal (only
-- one company, "First Advantage", exists and almost no exposure finding resolves
-- to it). The specific org name stays in the finding's name/summary prose.
ALTER TABLE findings
	ADD COLUMN IF NOT EXISTS affected_party text NOT NULL DEFAULT 'unknown';

-- Re-runnable: drop-then-add, since Postgres has no ADD CONSTRAINT IF NOT EXISTS.
ALTER TABLE findings
	DROP CONSTRAINT IF EXISTS findings_affected_party_chk;
ALTER TABLE findings
	ADD CONSTRAINT findings_affected_party_chk
	CHECK (affected_party IN ('self', 'external', 'unknown'));

-- Partial index: the filter only ever selects the classified rows, and most rows
-- stay 'unknown', so excluding them keeps the index small.
CREATE INDEX IF NOT EXISTS idx_findings_affected_party
	ON findings (affected_party)
	WHERE affected_party <> 'unknown';
