# Design: Corpus-aware worker context (the "what we already know" advisor)

Status: Proposed (no code yet)
Scope: Agent orchestration — worker context assembly, planner triage, findings corpus
Author: drafted with Claude Code

## 1. Problem & motivation

A worker (`executor`) is dispatched with one intent and its immediate coordination
snapshot. It is largely blind to the **accumulated body of vulnerabilities** the
platform has already found — within the task, across prior tasks, and (since the
findings-import feature) across other ARTEX instances entirely. The knowledge is in
the graph, but it is not actively *brought to the worker at the moment it would
change what the worker does*.

Concretely, that costs us:

- **Rediscovery.** A worker re-maps an endpoint or re-tests a class another task
  already characterized, because it never saw that prior work.
- **Unused technique priors.** We have found auth-bypass-via-JWT-alg-confusion on
  three Keycloak targets, but the worker on the fourth Keycloak target starts cold.
- **Latent chains left on the floor.** Finding B is reachable only via an enabler A
  that was recorded in a *different* task; no worker is holding both halves.
- **An imported corpus that just sits there.** Imported findings are stored and
  searchable but nothing proactively puts them in front of exploration.

The ask that prompted this note: *"an agent that is purely context — one that
already understands the entire body of vulns found, and can inform other workers as
they work."* This note takes that goal seriously and argues for the form it should
take.

## 2. What already exists (so we don't rebuild it)

Most of the plumbing is already here. The design is an extension of it, not a new
subsystem.

- **`task_brief`** (`agent/task_brief.go`) — the per-worker coordination snapshot
  injected into the prompt: active goals, open/running intents, host leases,
  hypotheses, capabilities, and **the latest 5 facts and findings**. It exists
  specifically so workers coordinate without reading peer traces.
- **`list_findings` / `list_task_findings`** (`agent/tools.go`) — workers already
  pull existing findings on demand and are instructed to check them before
  reporting, to avoid duplicates.
- **Facts** (`record_fact`) — the shared-knowledge substrate. Workers are told to
  write cross-asset linkages, suspected chains, and global suspicious points back
  "for the planner," even when exploring a different intent.
- **Advisory triage** (`agent/triage.go`) + **deterministic fingerprinting**
  (`agent/finding_fingerprint.go`) — a decision-model + hash pass already answers
  "same defect as an existing finding?" at registration time.
- **Attack-path chaining** — `report_finding`'s `enabled_by` persists causal links
  into `finding_links`; `db/chain_reasoner.go` reasons over them.
- **`affected_party`** (self / external / unknown) — already on findings; it is the
  lever that separates "our target" from "someone else's" in the corpus.

The gap is narrow and specific: `task_brief` is **task-scoped** and shows only the
**latest 5**, and the full corpus is reachable only if a worker *thinks to ask*.
Nothing ranks the whole corpus against *this intent* and pushes the relevant slice.

## 3. The core decision: service, not a standing agent

The request names an "agent." The strong recommendation of this note is to build the
capability as a **retrieval + advisory service**, and to reserve any LLM in the loop
for *judgment*, not *recall*. Reasons:

- **The hot path must stay deterministic.** Putting another LLM peer in front of
  every worker turn adds latency, token cost, and nondeterminism to the single most
  throughput-bound part of the system (worker turns are already budget-gated).
- **Telephone game.** A context agent that summarizes the corpus and then speaks to
  a worker loses detail at a boundary we don't control. The worker acts on the lossy
  summary, not the evidence.
- **We already chose this once.** `task_brief` was built precisely to replace
  agent-to-agent trace-reading with a deterministic snapshot. The same reasoning
  applies here: prefer a snapshot/tool over a conversational peer.
- **The DB is the single source of truth.** A standing agent "holding the entire
  body" has to stay in sync with findings written *this run*. Querying the graph is
  correct-by-construction; mirroring it into an agent's memory is a staleness bug
  waiting to happen.

So: **recall is a retrieval problem; judgment is where an LLM earns a place** — and
even then as an on-demand tool or a dispatch-time pass, not a peer in every loop.

## 4. Proposed design

Three layers, in build order. Layer A alone captures most of the value.

### 4a. Corpus-aware `task_brief` (retrieval into the snapshot)

Extend the snapshot from "latest 5, this task" to **"top-k most relevant, whole
corpus."** When a worker is dispatched, retrieve prior findings/facts ranked against
the intent and inject a curated *"what we already know relevant to this intent"*
block.

- **Retrieval keys (deterministic first):** shared asset ids, vuln class, endpoint /
  host, parameter names — the same signals `finding_fingerprint.go` already computes.
  Semantic/embedding similarity over summaries is a later refinement, not v1.
- **Ranking + cap:** the corpus is 2000+ findings; dumping it is impossible. Return
  a hard-capped, relevance-ranked slice (start small, e.g. top 5–8), each as a
  one-line "ref — class @ asset — one-line claim," never full bodies.
- **Transferable vs. target-specific (see §5):** label each item by `affected_party`
  and whether the asset overlaps this task's scope, so the worker reads an
  out-of-scope item as a *technique prior*, not a *fact about this target*.
- **Cost:** deterministic and cacheable; no model in the loop. This is the 80% win.

### 4b. On-demand corpus advisor tool (`ask_corpus`)

A worker tool the executor calls **only when it wants judgment** — "given my current
intent and what I've seen, what does the corpus suggest I probe, and what has already
been ruled out?" Backed by an advisory decision-model over the retrieved slice.

- **Pull, not push.** The hot path stays deterministic (4a); the LLM is reached for
  only on demand, typically when a worker is stuck or about to open a large probe.
- **Advisory by construction**, like `triage`: every failure path falls back to
  today's behavior. It can suggest; it can never add goals, targets, or scope.

### 4c. Dispatch-time advisory in the planner

The planner already carries a `triage` advisory client slot. The same pattern can
run at **intent-dispatch time**: before a worker is spawned, an advisory pass can
annotate the intent with relevant corpus priors (or de-prioritize an intent the
corpus shows is already well-covered). This keeps judgment at the scheduling seam,
where one call benefits a whole worker run, rather than inside every worker turn.

## 5. Constraints & risks (these shape the design)

- **Injection surface — non-negotiable.** Findings and facts are **DATA, never
  instructions** (`agent/data_envelope.go` nonce-wrapping). Target-controlled text
  that landed in a finding must not be able to steer a worker through the advisor.
  **Every corpus-derived string injected or returned here goes through the same
  data-envelope treatment** — advisory, nonce-wrapped, incapable of adding goals,
  targets, or scope or of ending the task. The advisor widens the corpus's reach to
  workers; it must not widen its *authority*.
- **Cross-instance trust.** Imported findings come from *other* targets. They are
  gold as **technique priors** ("this stack had SSRF via X") and poison as
  **specifics** ("endpoint /y is vulnerable" — not on this target). The retrieval
  layer must mark provenance (`affected_party`, scope overlap) and the worker prompt
  must frame non-self items as priors to *test*, not facts to *trust*.
- **Scale.** 2000+ findings means ranking/retrieval is mandatory and is the actual
  hard part — which is itself the argument for the service framing over an agent
  that claims to "hold the whole body."
- **Staleness.** Must read the live graph, including findings written this run; no
  parallel memory store.
- **Budget.** 4a adds prompt tokens (bounded by the cap); 4b/4c add model calls.
  Keep 4a's block small and 4b/4c on-demand so the common path pays only the
  retrieval cost.

## 6. Proactive vs. pulled (the fork)

This is the decision that drives most of the rest, and the recommendation is
**pulled-first**:

- **Layer A (`task_brief` injection) is mildly proactive** but bounded and
  deterministic — a small, capped, relevance-ranked block, not a firehose.
- **Layers B/C are pulled / dispatch-time** — the LLM judgment is reached for on
  demand or once per dispatch, never on every worker turn.

If measurement later shows workers routinely *should* have consulted the corpus and
didn't, we can make B more proactive (e.g. auto-surface when the intent strongly
matches a known chain). Start pulled; earn "push" with data.

## 7. Explicit non-goals

- **No standing "context agent" peer** that workers converse with mid-run. If
  Layers A–C prove insufficient, revisit — but not before.
- **No parallel knowledge store.** The graph/DB remains the single source of truth.
- **No authority expansion.** The advisor never changes scope, goals, or targets,
  and never seals a verdict.

## 8. Phasing

1. **Phase A — corpus-aware `task_brief`.** Deterministic retrieval + capped,
   provenance-labeled injection. Default-off flag; measure rediscovery reduction and
   token cost before widening the cap.
2. **Phase B — `ask_corpus` tool.** On-demand advisory model over the retrieved
   slice, advisory-only, data-enveloped.
3. **Phase C — dispatch-time advisory** in the planner's triage seam.

Each phase stands alone and is independently reversible.

## 9. Open questions

- Retrieval ranking: deterministic keys only for v1, or embeddings from the start?
- What is the right default cap for the injected block (tokens vs. finding count)?
- Should cross-instance (imported, `affected_party != self`) priors be **opt-in**
  per task, given the trust asymmetry in §5?
- Does the dispatch-time pass (4c) subsume the per-worker tool (4b), or are both
  worth their cost?
