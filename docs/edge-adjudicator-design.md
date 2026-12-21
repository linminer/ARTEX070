# Evidence-grounded edge adjudicator — design

**Status:** Design (2026-12-21). Unimplemented.
**Depends on:** `finding_links` (migrations 0035/0037), the `inferLLMChains` LLM-judge seam (`server/chain_reasoner.go`, `db/chain_reasoner.go`), proof retrieval (`db.GetFindingTraffic`, `evidence.Store.OpenBody`).
**Sibling:** [finding-rootcause-clustering-design.md](finding-rootcause-clustering-design.md) — root-cause clustering consumes the *adjudicated* graph this produces.

> Examples below are deliberately abstract (vuln classes, not client specifics). Do not add a named target's hosts, finding IDs, or exploit mechanics to this document.

## The problem

The causal graph is the substrate every higher-order feature reasons over — attack-path risk uplift, the credential-dependency retest guard, chain-retest ordering — and it is almost entirely unverified. On a representative corpus the `finding_links` edges are overwhelmingly `source='inferred'` at confidence 0.30–0.40, with essentially no `agent`, `operator`, or even `inferred_llm` edges. These are keyword/category heuristics (`CredentialDependencyHeuristicsTargeting` and the lateral passes), never checked against the actual proof of either endpoint.

That noise is not hypothetical. While validating the credential-dependency retest, the Rung-0 guard fired on several semantically wrong edges — e.g. an inferred credential edge from a leaked-service-credential finding to an exploit that in fact authenticated *anonymously*, and another to a finding whose forgeable static secret is unrelated to that credential — and in each case the retester had to reason its way *out* of a dependency the graph asserted. The guard is only as good as the edges; the edges are guesses.

## Goal

An **evidence-grounded judge** that reads the actual proof of both endpoints of an inferred edge and renders a verdict:

- **confirmed** — the proof shows A's outcome supplies a precondition B's exploit consumed; upgrade confidence, mark adjudicated, cite the bridging request/response.
- **refuted** — the proof shows no such dependency (or the two are unrelated mechanisms); mark the edge refuted so consumers exclude it.
- **revised** — the dependency is real but the *kind* is wrong (e.g. `enables` → `pivots_to`); change the kind and set confidence.

The judge is a low-authority, read-only reasoner that mirrors the retester's ethos and rides the `inferLLMChains` seam.

## Design principles

1. **Low-authority judge.** Reads evidence; no exec, no forge, no mutation of findings. Exactly the retester's posture — a judge, not an actor.
2. **Overlay, never destructive.** The raw `inferred` edge is never deleted. An adjudication is a separate record that *overlays* it, so an operator always sees "heuristic asserted X at 0.4; the judge refuted it, here's why." Auditable and reversible.
3. **Evidence-grounded and conservative.** A verdict must cite the specific requests/responses/controls that do or do not bridge the two findings — the same discipline the retester's adversarial gate already enforces ("cites the specific requests, responses, or controls"). Absent a citable bridge, **leave the edge as low-confidence `inferred`** — never fabricate confidence.
4. **Idempotent, re-runnable, model-comparable.** Mirror `inferLLMChains`: `profile_id` to run a specific backend, a dry eval variant that scores without writing, idempotent persist.
5. **Opt-in, default-off.** `edge_adjudication_enabled` setting, mirroring `corpus_brief_enabled` / `wafir_enabled`.

## Schema

New migration `00NN_finding_link_adjudication.sql` — an overlay table, one row per adjudication of an edge (latest wins; history retained for audit):

```sql
CREATE TABLE IF NOT EXISTS finding_link_adjudication (
    id               BIGSERIAL PRIMARY KEY,
    finding_link_id  BIGINT NOT NULL REFERENCES finding_links(id) ON DELETE CASCADE,
    verdict          TEXT   NOT NULL CHECK (verdict IN ('confirmed','refuted','revised')),
    adjudicated_confidence DOUBLE PRECISION,       -- 0..1, validated server-side
    adjudicated_kind TEXT CHECK (adjudicated_kind IS NULL
                                 OR adjudicated_kind IN ('enables','pivots_to','escalates')),
    rationale        TEXT   NOT NULL,              -- cites the bridging (or missing) evidence
    cited_evidence   JSONB,                        -- request/response/control refs the judge leaned on
    model            TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_fla_link ON finding_link_adjudication (finding_link_id, id DESC);
```

**Effective-edge reader.** Downstream consumers stop reading `finding_links` raw and read the *effective* graph: each edge overlaid with its latest adjudication — `confirmed`/`revised` → use `adjudicated_confidence` (and `adjudicated_kind`); `refuted` → excluded from the consumed graph; un-adjudicated → the raw `inferred` edge at its heuristic confidence. One accessor, `db.EffectiveFindingLinks(...)`, that existing readers switch to.

> *Alternative considered:* widen `finding_links.source` to add `'adjudicated'` and mutate the row in place. Rejected — it loses the "heuristic said X, judge said Y" audit trail and makes re-runs lossy. The overlay table keeps both.

## Feeding the judge

For an edge `A → B`, the candidate digest assembles, for **both** endpoints: `vulnclass`, `name`, the evidence/counterevidence text, and the proof binding (`GetFindingTraffic` → the `Role=="proof"` binding's `ReqHead`/`RespHead`, plus `evidence.Store.OpenBody` for bodies — the same read path the verifier and retester use). The prompt poses one question: *does A's demonstrated outcome (a leaked/minted credential, an SSRF primitive, an RCE, an access) actually supply a precondition that B's proof consumed?* The judge answers with a verdict + the citation.

## Phasing

- **Phase A — storage & candidates.** Migration + `db/finding_link_adjudication.go` (`SaveEdgeAdjudications` idempotent; `EffectiveFindingLinks` reader) + `EdgeAdjudicationCandidates(limit)` (inferred edges needing review, severity/degree-ordered, capped — mirror `ChainReasonCandidates`).
- **Phase B — the judge.** DB-half `BuildEdgeAdjudicationPrompt` + `ParseEdgeVerdicts`; server-half `runEdgeAdjudicator(prov,cfg,cands)` (extracted, no persist — like `runChainReasoner`) + `adjudicateEdges` handler (`POST /api/exploration/edges/adjudicate`, authenticated, 120 s) returning `{adjudicated, confirmed, refuted, revised, candidates, model, stop_reason}`; opt-in `edge_adjudication_enabled`. Adversarial, evidence-citing, conservative prompt (reuse the retester's adversarial-gate markers).
- **Phase C — consumers read the effective graph (the payoff).** Switch the credential-dependency retest context, attack-path risk uplift, and chain-retest ordering to `EffectiveFindingLinks`. The Rung-0 guard now conditions on adjudicated edges, so it stops firing on refuted links.
- **Phase D (deferred) — eval & UI.** A dry eval handler mirroring `server/chain_eval.go` to compare models/prompts over an operator-labeled edge set; confidence/"refuted" badges in the attack-path UI. API-first, like `inferLLMChains`.

## Verification

- throwaway-pg db tests: candidate query, idempotent save, and the effective-edge reader under `confirmed`/`refuted`/`revised` overlays.
- prompt marker tests (no DB), asserting the adversarial/citation markers survive prompt-upgrade.
- An eval over a hand-labeled slice of the live edges. Seed oracle labels from operator-reviewed cases: a credential edge whose target never consumed that credential (an anonymous or unrelated-secret exploit) should come back **refuted**; a genuine chain where a leaked/minted token is actually replayed downstream should come back **confirmed**.
