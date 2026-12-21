-- Attack-path chaining: credential typing for a finding_links edge.
--
-- When the chain reasoner identifies an edge whose mechanism is CREDENTIAL OR TOKEN
-- REUSE — "the target authenticates with a credential (a JWT, session cookie, API
-- key, OAuth token) that the source finding leaks, mints, or forges" — it types that
-- edge here with the credential CLASS. The class is the load-bearing field: a
-- downstream retest uses it to tell whether a remediation that closed one credential
-- source covers a dependent of the SAME class, rather than everything downstream.
--
-- This is a sibling of finding_links, not a column on it: most edges are not
-- credential dependencies, so the edge stays lean, and typing can be attached to an
-- edge a deterministic pass already created without typing. One typing per edge
-- (link_id PK). The FK cascades: dropping the link drops its typing.
--
-- These rows are model hypotheses (the reasoner's source is 'inferred_llm'), to be
-- consumed as a PRIOR, never as a verdict: a retest still verifies current state.
CREATE TABLE IF NOT EXISTS finding_link_credential (
    link_id          BIGINT PRIMARY KEY REFERENCES finding_links(id) ON DELETE CASCADE,
    credential_class TEXT NOT NULL DEFAULT 'unknown',
    rationale        TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
