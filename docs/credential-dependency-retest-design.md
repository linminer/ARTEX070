# Design: Credential-dependency–aware retesting

Status: **Phases A, B, and C implemented.** A: corpus pass types credential-dependency
edges. B: the Rung 0 retest guard consumes them (retest context flags a
credential-dependency target; the retester prompt forbids sealing `reproduced` on a
re-sent stale credential). C-1 (the "up" direction, conditioning): the retest context
carries the transitive upstream chain with each source's current state, and the retester
prompt conditions the leaf on it (a source already fixed ⇒ lean fixed; a source still
reproduced ⇒ precondition live, test directly). C-2 (the explicit action): a
`POST …/findings/{id}/retest-chain` operator action enqueues the chain source-first as a
tracked batch, and surfaces the finding's same-class **dependents** as read-only
suggestions (the "down" direction — never auto-enqueued, never an auto-verdict). **Phase
D** (the forge/acceptance probe) stays deferred, and the strict source-before-leaf
*scheduler* is intentionally out (conditioning handles ordering; edges are heuristic).
Scope: Findings retesting subsystem + the attack-path chain reasoner.
Builds on: `docs/retest-poc-replay-design.md` (the replay tier) and `db/chain_reasoner.go`
(the corpus-wide LLM attack-path pass).
Author: drafted with Claude Code.

---

## 0. Problem

A finding's exploit often authenticates with a credential the tester **minted or
forged** — a bearer JWT signed with a leaked key, a forged session cookie, a token
crafted from leaked material. The remediation closes the *forging / minting* vector.
But the token captured at proof time is frequently still accepted (it was never
revoked). On retest, the system re-sends that captured token:

- the agentic path serves the recorded request headers verbatim
  (`server/finding_retests.go` → `retestProofTraffic`, incl. `Authorization`/`Cookie`);
- the replay tier copies them byte-for-byte (`server/retest_replay.go` →
  `buildReplayRequest`; auth/cookie are **not** in its hop-by-hop skip list).

So a **stale forged token that still works** produces a byte-match → verdict
`reproduced` → a **false "still vulnerable."** The team fixed it; the tool calls them
liars.

### The unguarded dual
`docs/retest-poc-replay-design.md` establishes one cardinal rule: a replay may assert
`reproduced` but **never** `fixed` — because for a remediation tool a false "fixed" is
the worst error. Every safeguard there is tuned against false-*fixed*. The credential
case is the **opposite, unguarded error**: a false-*reproduced*. This design adds the
missing counterpart safeguard.

### Why you can't just "re-check acquisition"
"Where else can we get a JWT?" is unanswerable in general — you can enumerate the
credential sources you *found*, never the ones you didn't (a second leaked key,
`alg:none`, RS256→HS256 confusion, `kid` injection, SSRF into a secret store, XSS token
theft). The **acquisition** question ("can I still get a token?") is enumeration-bound
and fails open. The **acceptance** question ("does the target still accept a token of
the exploited class?") is enumeration-*proof*: you test it at the validation boundary.

---

## 1. Grounded facts (code + live corpus, Dec 2026)

These shaped the design and should be re-confirmed if stale:

- **The retester is a deliberately low-authority judge.** It is bound to exactly two
  tools — `get_finding_retest_context` (read) and `record_finding_retest_result`
  (write). It has **no** credential-store access (`list_task_credentials` /
  `save_task_credential` are worker/pentest-only), **no** `exec`/`shell`, and no
  forging path. The retest sandbox inherits only the source task's egress; "the finding
  snapshot, notes, and conversation approval pins grant no egress"
  (`server/finding_retest_sandbox.go`). **Consequence: it cannot forge a token today.**
- **The dependency edges are heuristics.** `finding_links`: 975 findings, 1337 `enables`
  edges, **all** `source='inferred'`, confidence **0.4**, derived by
  `InferAttackPathLinks` from exploration-DAG ancestry × enabler-category (RCE / pivot /
  `working_credentials`). That is topological proximity, **not** verified data-flow.
  **26** enabler findings fan out to **327** dependents (⅓ of the corpus).
- **The corpus LLM pass exists but has not run here.** **Zero** `inferred_llm` edges
  live. `db/chain_reasoner.go`'s `chainReasonSystemPrompt` already instructs the model
  to find chains of *"credential or token reuse, a leaked secret"* — the reasoning we
  want is in scope — but it emits a coarse `{from,to,kind,confidence,rationale}` with a
  generic `enables` kind and a free-text rationale, **no credential class**, and it is
  API-only (no UI), so it was apparently never invoked on this instance.
- **The replay tier is off** (`ARTEX_RETEST_REPLAY` unset on the live box), so today's
  false-positive risk is the *agentic* path concluding `reproduced` off a stale token.
- **Verdict vocabulary is fixed** in three must-stay-in-sync places — the `schema.sql`
  CHECK, the Go guard at `db/finding_retests.go:521`, and the typed set in
  `agent/retest_eval.go`. We do **not** extend it. Next migration: **0044**.

---

## 2. Architecture — corpus identifies + types; retest consumes + verifies

Two responsibilities, each where it is done best:

- **Corpus pass (proactive, batch, LLM): IDENTIFY + TYPE** the credential-dependency
  structure. Relationship-mapping over the whole corpus is what the chain reasoner is
  *for*, and it sees every credential flow at once — strictly better than retest
  re-deriving a dependency per-finding.
- **Retest (reactive, per-finding, current-state): VERIFY + ACT.** It *consumes* the
  pre-typed edge and confirms the current state. It **never** re-derives the
  relationship, and it **never** auto-cascades a verdict off an edge.

The governing discipline: **a typed edge is a better *prior*, not a verdict.** Edges are
model hypotheses (0.4 deterministic / ~0.5 LLM, operator-confirmable). The corpus model
*aims* the retest; the retest still proves the current state, and retest **never
depends** on the corpus model being present or correct — it always keeps a fallback.

---

## 3. The typed credential-dependency edge

Today an edge carries `kind` + `confidence` + free-text `rationale` only. Add, for a
credential chain, a structured record keyed to the edge:

```
credential dependency:
  dependency_type = credential
  credential_class = e.g. "jwt:rs256:key=<kid>" | "session-cookie" | "api-token" | …
  rationale / evidence  (the reasoner's one-sentence mechanism)
```

The **class** is the load-bearing field: it is what answers "where else can we get a
JWT" — the down-suggestion resolves *same-class* dependents, not "everything downstream."

Storage (open, §9): a sibling table `finding_link_credential(link_id FK, class, …)`
keeps `finding_links` lean and reflects that most edges are not credential edges —
preferred — vs. nullable columns on `finding_links`.

---

## 4. Phasing

### Phase A — corpus pass types credential edges (IDENTIFY)
- Extend `chainReasonSystemPrompt` + `ChainProposal` so a credential/token-reuse chain
  additionally emits the `{dependency_type, credential_class}` typing.
- Extend `SaveLLMChainLinks` to persist the sibling credential record.
- Migration **0044** for the sibling table.
- **Run it.** The pass is dormant here; wire a trigger (and decide cadence, §9). Gate
  behind a default-off setting (house pattern: `wafir_enabled`, `corpus_brief_enabled`).

### Phase B — Rung 0: the retest guard (VERIFY, prompt-only, no new authority) — IMPLEMENTED
Implemented as: `get_finding_retest_context` now returns a `credential_dependency` block
(typed edges via `CredentialDependenciesTargeting`, plus the deterministic
working-credentials fallback via `CredentialDependencyHeuristicsTargeting`), and
`RetesterDefaultPrompt` carries the guard clause. No new tool, no new authority.

- The retester consults whether the finding under test is the **target** of a
  credential-dependency edge. If so, a stale-token byte-match **may not seal
  `reproduced`**: record **`inconclusive`**, flagged "needs credential re-verification."
- **Fallback** when the corpus model hasn't typed it: the existing `working_credentials`
  category / deterministic enabler edge as a coarse heuristic. Retest never *requires*
  the corpus model.
- **This ships the false-positive fix** — it converts a false-`reproduced` into an
  honest `inconclusive`, with zero authority change.

### Phase C — Rung 1: chain-aware retest (VERIFY via the source)
C-1 IMPLEMENTED (the "up"/conditioning half): `CredentialDependencyChain` resolves the
transitive upstream sources (typed + heuristic edges, depth-capped, cycle-safe) with each
source's current state; `get_finding_retest_context`'s `credential_dependency.sources`
surfaces it, and `RetesterDefaultPrompt` conditions the leaf on it.
C-2 IMPLEMENTED (the explicit action + "down"): `POST …/findings/{id}/retest-chain`
(`server.retestChain`) enqueues the chain deepest-source-first then the finding, as one
tracked batch (reusing the batch primitive via `enqueueRetests`), and returns the
finding's same-class dependents (`db.CredentialDependentsOf`) as un-enqueued suggestions.
No auto-verdict; the strict scheduler stays out.

- **The elegant part:** retesting the credential-*source* finding is a **normal replay**
  ("is the mint / leak still live?") — which **sidesteps the forging gap entirely**, no
  new capability needed.
- **Up:** on retest of a credential-dependent finding, retest its source finding(s)
  first and condition the leaf on the result.
- **Down:** when an enabler root verdicts `fixed`, **requeue its same-class dependents as
  *suggested* retests** (each gets its own real verdict). **No auto-verdict-cascade** —
  the heuristic edges are only trustworthy enough to decide *what* to retest, so a wrong
  edge wastes a retest, never produces a wrong "fixed."
- **Explicit action, not default.** "Retest chain" is an operator action with visible
  blast radius (it retests/re-verdicts other findings). Bounded by depth cap, cycle
  detection, and dedupe against in-flight retests (`CreateFindingRetest` already dedupes
  per finding). Today a retest is one-finding-one-conversation and `retest_batches` is a
  flat list — this adds a dependency-ordered scheduler over the existing primitive.

### Phase D — Rung 2: the acceptance probe (deferred; authority expansion)
- Give the retester a **scoped re-acquire / forge tool** (credential-store access +
  mint/sign) so it can forge a *fresh* token of the exploited class and test acceptance
  directly — the enumeration-proof, graph-independent correctness check.
- This **expands the retest agent's authority** in a security product and must be
  justified: build it only if Phases B–C prove insufficient. The chain (Phase C) already
  routes around the forging gap for the common case.

---

## 5. Verdict rules (enum unchanged)

| Situation | Verdict |
|---|---|
| Source re-acquire / replay fails + live baseline (mechanism gone) | **`fixed`** (existing semantics: "the mechanism the exploit depended on is structurally gone") |
| Fresh forgery of the exploited class accepted (Rung 2) | **`reproduced`** |
| Credential-dependency target, stale token works, re-acquisition unverifiable | **`inconclusive`** (Rung 0 guard) |
| Source `fixed` but the **old captured token still works** | source finding `fixed` **+ raise a separate "issued tokens not revoked" finding** |

- The enabler → dependent relationship **never** auto-flips a dependent's verdict; a
  root's fix only **suggests** dependent retests.
- No client report off inference: a dependent's `report_state` stays `none` until an
  independent retest confirms it (the `fixed` path's `report_state → Submitted` is only
  ever reached by a real, direct retest).

---

## 6. Risks & safeguards

| Risk | Safeguard |
|---|---|
| **False `reproduced`** on a stale forged token | Rung 0: a credential-dependency target cannot seal `reproduced` on a captured-token match; re-verify or `inconclusive`. |
| **False `fixed`** cascaded over a heuristic edge | No auto-verdict-cascade. "Down" only *suggests* retests; each dependent gets a real verdict. |
| Corpus model stale / never ran | Retest keeps a fallback heuristic and treats every edge as a hint to verify; it never *depends* on the model. |
| Retester over-authorized | Phases A–C grant **no** new target-facing capability. Rung 2's forge tool is deferred and explicitly scoped. |
| "Retest chain" surprises operators by mutating other findings | Explicit action, visible blast radius, depth-capped, not the default retest. |
| Edge is a false dependency | "Up" wastes a retest (safe); "down" only suggests (safe). Edges stay operator-confirmable hypotheses. |

---

## 7. Non-goals

- Replacing the agentic retest — this is a correctness guard + a coverage layer on top.
- An auto-verdict-cascade — **explicitly rejected** (edges too heuristic to flip verdicts).
- Expanding the retest verdict enum — the three existing verdicts suffice.
- Vendor WAF anything — that is WAFIR's lane.

---

## 8. Flow

```
corpus pass (Phase A, proactive):
    reason over all findings → type credential-dependency edges (source, class)

retest(finding F) (Phases B/C, reactive):
    dep = credential-dependency edge targeting F?   (corpus model, else heuristic fallback)
    if dep:
        # Rung 0 guard — never false-reproduced
        a stale-token match alone cannot seal `reproduced`
        # Rung 1 — verify via the source, no forging
        retest dep.source first (normal replay: is the source still live?)
            source fixed + baseline live  -> F leans `fixed`;
                                             if old token still works -> raise revocation-gap finding
            source reproduced             -> F's precondition is live -> test F directly
            unverifiable                  -> `inconclusive`
    else:
        retest as today
on an enabler root verdicting `fixed` (Phase C, down):
    suggest retests for its same-class dependents   # never auto-verdict
```

---

## 9. Open decisions

1. **Build order:** chain-first (Phases B→C) vs. building the forge capability (Phase D)
   early. **Recommend chain-first** — it routes around the forging gap and grants no new
   authority.
2. **Edge storage:** sibling `finding_link_credential` table vs. nullable columns on
   `finding_links`. **Recommend the sibling table.**
3. **Corpus pass cadence:** on-demand, periodic, or on-corpus-change — and what triggers
   the initial populate (it has never run here).
