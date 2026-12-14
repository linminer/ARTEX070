-- Attack-path chaining (slice 5): LLM-inferred links need their own source value.
--
-- The reasoner proposes causal edges by reading across findings; those are model
-- hypotheses, distinct from the agent's assertions ('agent'), the DAG/lateral
-- heuristics ('inferred'), and operator edits ('operator'). A separate
-- 'inferred_llm' source lets the UI mark them as model-proposed and lets operators
-- confirm or dismiss them, without conflating them with the deterministic passes.
--
-- Widen the source CHECK to admit it. The inline CHECK from migration 0035 is
-- auto-named finding_links_source_check (Postgres names a single-column column
-- CHECK <table>_<column>_check); drop and re-add it with the extra value.
ALTER TABLE finding_links DROP CONSTRAINT IF EXISTS finding_links_source_check;
ALTER TABLE finding_links ADD CONSTRAINT finding_links_source_check
    CHECK (source IN ('agent', 'inferred', 'inferred_llm', 'operator'));
