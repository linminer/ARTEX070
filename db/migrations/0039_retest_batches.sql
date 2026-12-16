-- Tracked retest batches: a paste-and-retest launch is remembered as one effort
-- so the operator can watch that specific set to completion and export the list
-- of tested findings. A batch groups the findings that were actually launched
-- (started or already in progress); skipped/not-found references are not members.
--
-- Each member is anchored to the specific retest it launched (retest_id), not
-- just the finding, so a later unrelated retest of the same finding does not
-- reopen a completed batch. Deleting the batch, a member's finding, or its
-- retest cascades the membership away; the retest and finding themselves are
-- never touched by a batch.
CREATE TABLE IF NOT EXISTS retest_batches (
    id         BIGSERIAL PRIMARY KEY,
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS retest_batch_members (
    batch_id   BIGINT NOT NULL REFERENCES retest_batches(id) ON DELETE CASCADE,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    retest_id  BIGINT NOT NULL REFERENCES finding_retests(id) ON DELETE CASCADE,
    PRIMARY KEY (batch_id, finding_id)
);

-- Progress reads join members to their anchored retest; the PK already serves
-- per-batch lookups, this serves the reverse (a retest/finding → its batches)
-- and keeps the cascade deletes from scanning.
CREATE INDEX IF NOT EXISTS idx_retest_batch_members_retest ON retest_batch_members(retest_id);
