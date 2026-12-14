-- Remediation as a first-class, queryable field (slice 2 of making the fix a
-- first-class citizen). Every detailed report already contains a consistent
-- "## Remediation" section — the prioritized fix the teams act on — but it was only
-- reachable by parsing the full report blob.
--
-- Rather than store a copy the agent must keep in sync, remediation is a STORED
-- generated column derived from report in the database. That means it is always
-- consistent with the report, is computed for every existing row the moment the
-- column is added (the backfill is free), and needs no change to any report-write
-- path — the existing `UPDATE findings SET report=...` recomputes it automatically.
--
-- The extractor mirrors web/src/lib/remediation.ts: take the body after the
-- "## Remediation" heading, keep deeper (###+) sub-headings, and stop at the next
-- level-1/2 heading or end of report. The body is matched with a negative lookahead
-- rather than a lazy `.*?` because Postgres sets greediness from the FIRST quantifier
-- in the regex, so a lazy quantifier here would run greedy and swallow later sections.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation TEXT
    GENERATED ALWAYS AS (
        nullif(btrim(substring(report FROM '(?is)##[ \t]+Remediation[^\n]*\n((?:(?!\n#{1,2}[ \t]).)*)'), E' \t\n\r'), '')
    ) STORED;
