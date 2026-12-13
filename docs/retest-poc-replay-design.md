# Design: Replay-first retesting (PoC fast path)

Status: Phase 0 + Phase 1 (core) implemented; later phases proposed
Scope: Findings retesting subsystem
Author: drafted with Claude Code

## 0. Implementation status (v1 — what shipped)

The first implementation is intentionally narrower and stricter than the full
proposal below. It is a safe, default-off beachhead; the rest stays proposed.

- **Flag:** `ARTEX_RETEST_REPLAY` (off by default). When off, every retest runs
  the agentic path exactly as before. Skipped entirely under
  `ARTEX_SANDBOX=required`, where all target traffic must stay inside the sandbox.
- **Eligibility (narrower than §7):** exactly **one** `proof` snapshot, an HTTP(S)
  URL, and a request body within `replayMaxReqBody` (1 MiB). The exact recorded
  request body is loaded from the evidence store (content-addressed, hash-verified),
  so a body-bearing proof of **any method** — POST/PUT included — is replayed
  byte-for-byte; a bigger body, or a multi-snapshot proof, goes to the agent. The
  method is **not** restricted: replaying a recorded POST re-sends the same exploit
  the agentic retest would re-run, under the same egress scope, target gate and
  stealth cadence, and the tier still only ever seals `reproduced`.
- **Assertion (stricter than §6):** a reproduction is a **byte-for-byte** match of
  the live response to the recorded proof — identical status, body length and body
  `sha256`. No status-class/marker heuristics in v1; anything that is not identical
  escalates. This keeps false "still vulnerable" rare and false "fixed" impossible.
- **Verdict:** replay emits **`reproduced` only**. Non-reproduction, ineligibility,
  unreachable host, or any uncertainty **escalates to the agentic retest** (it does
  not record `inconclusive` itself). The "fixed" judgment stays with the agent.
- **Phase 0:** `finding_retests.kind` (`'agentic'` default, `'replay'` on a replay
  seal) is added so history/metrics can tell the two apart.
- **Concurrency (§5):** the replay runs as **phase 1** of `runRetestConversation`,
  gated by a dedicated `replaySem` pool (`ARTEX_REPLAY_CONCURRENCY`, default 16) and
  never holding a `retestSem` slot. The row stays `pending` through the replay; a
  hit seals it there and the agent never runs, while a miss leaves the row `pending`
  and escalates to **phase 2** (the agentic retest, gated by `retestSem` as today).
  So a bulk retest confirms its replay-eligible findings in parallel on the cheap
  pool, and only the misses compete for the scarce agentic slots.
- **Egress:** the replay send uses the same target-pinned dialer + egress governor
  (noise profile pacing) as agent traffic, and does not follow redirects.

The sections below are the original proposal and remain the roadmap for phases 2+.

## 1. Problem & motivation

Today every retest is an **agentic LLM run**: a retest conversation re-attempts to
reproduce a finding, reasons through it with tools, and returns a verdict
(`reproduced` / `fixed` / `inconclusive`). That design is correct and adaptive, but:

- It's **expensive and throughput-bound.** Retest LLM turns are gated by
  `retestSem` (`ARTEX_RETEST_CONCURRENCY`, default 3; recently raised to 6 on the
  live instance). A large retest backlog drains slowly, and raising the cap trades
  directly against provider 429s and headroom for running tasks.
- It **re-derives what we already captured.** For HTTP findings we already store the
  request/response that proved the vuln — the `proof`-role rows in
  `finding_traffic_bindings` (snapshotted traffic). We throw that away and ask an LLM
  to rediscover it.

**Opportunity:** most "is it still vulnerable?" checks are a deterministic replay of
an already-captured request. Replaying is cheap, instant, and embarrassingly
parallel — none of it touches the LLM semaphore.

## 2. Proposal (one sentence)

Add a **deterministic PoC-replay tier** that runs *before* the agentic retest:
replay the finding's captured proof traffic, and only fall through to the LLM retest
when the replay can't give a confident answer — **never** let a failed replay
conclude "fixed" on its own.

## 3. Non-goals

- Replacing the agentic retest. Replay is a fast filter, not the system.
- Scripting non-HTTP or stateful exploits in v1 (see §7).
- A general-purpose PoC authoring UI. v1 derives the PoC from existing bindings.

## 4. What a "PoC" is here

For v1, a finding's PoC is **the set of its `proof`-role traffic snapshots**, which
already exist:

- `finding_traffic_bindings(finding_id, snapshot_id, role, note, position)` — the
  `role='proof'` rows, ordered by `position`, are the reproduction sequence.
- Each snapshot carries the full request (method, URL, headers, body) and the
  original response it was captured against.

So for HTTP findings **the PoC is already captured** — v1 is mostly formalizing a
replay over data we have, not a new capture format. A finding is **replay-eligible**
when it has ≥1 `proof` snapshot whose target host is in the current `company_scope`.

### PoC record (optional, phase 2)
Later we can snapshot a normalized, self-contained PoC per finding (frozen request
sequence + the assertion that defines "still vulnerable") so the PoC is stable even
if bindings are edited. Phase 1 can derive it live from the `proof` bindings.

## 5. Replay engine

A replay run, per finding:

1. Resolve the ordered `proof` snapshots → a request sequence.
2. **Scope/egress gate first.** Every request goes through the same egress-scope
   check and target gate as any agent traffic (`company_scope`, egress guard). A
   PoC whose host is now out of scope is **not** replayed → `inconclusive`
   ("out of scope"), never `fixed`.
3. Respect the stealth cadence (the human-typing / timing regime) so bulk replay
   doesn't hammer a client target.
4. Send each request; capture the live response.
5. Evaluate the **reproduction assertion** (see §6).

Replays are cheap and parallel, bounded by a *separate*, larger limit than
`retestSem` (e.g. `ARTEX_REPLAY_CONCURRENCY`, default ~16) — they're network I/O,
not LLM calls, so they don't compete for provider concurrency.

## 6. Verdict rules (the important part)

The replay produces one of three outcomes, mapped onto the existing
`finding_retests` verdicts:

| Replay result | Meaning | Verdict | Next |
|---|---|---|---|
| Assertion still holds | Vuln reproduces byte-for-byte-ish | `reproduced` | **Done** — cheap confirm |
| Assertion clearly fails in a benign way | e.g. endpoint 404/410 gone, data absent | *(no verdict)* | **Escalate to agentic retest** |
| Can't tell / changed shape | 403/429/WAF, redirect, auth expired, 5xx, out of scope | `inconclusive` | **Escalate to agentic retest** |

**The one rule that matters: a replay may assert `reproduced`, but it may never
assert `fixed`.** A rigid replay that now gets a 403, a renamed endpoint, or a WAF
block looks "fixed" but the vuln may have merely **moved or been papered over**.
For a tool whose job is telling clients what's actually remediated, a false "fixed"
is the worst possible error. So replay only ever *confirms still-vulnerable* or
*defers*; the "fixed" judgment stays with the adaptive agentic retest.

### Reproduction assertion
Start simple and finding-type aware; store the assertion with the PoC:
- Default: status-class + a content signal captured at finding time (the marker the
  original PoC relied on — reflected payload, row leak, boolean-diff, header, etc.).
- The `note` on the `proof` binding often already describes "how this traffic
  supports the conclusion" — a good seed for the assertion, possibly LLM-synthesized
  **once** at capture time (not per retest).

## 7. Scope: which findings are eligible

**v1 — in scope:** HTTP/HTTPS findings with ≥1 in-scope `proof` snapshot and a
single-request (or short, stateless) reproduction.

**Deferred to the agentic path (not replayable in v1):**
- Multi-step / stateful chains, business-logic flows.
- Anything needing a *fresh* session, CSRF token, nonce, or time-bound value — the
  captured request is stale by construction.
- Timing / race conditions.
- Non-HTTP (TCP and other) findings.

These simply skip the replay tier and run the agentic retest as today, so nothing
regresses for them.

## 8. Integration with the existing model

- Reuse `finding_retests` (status `pending/running/completed/failed/stopped`,
  verdict `''/reproduced/fixed/inconclusive`). A replay is just a retest row with a
  `kind='replay'` (new column) so the UI/history can distinguish it.
- On a `reproduced` replay, the **existing** completion path applies unchanged:
  `verification_status → 'verified'` (+ note) when currently
  unverified/not_assessed/blocked. Good — a cheap replay still upgrades verification.
- Because replay never emits `fixed`, the `fixed` side-effects
  (`SetFindingStatusTx(FindingFixed)` + `report_state='submitted'`) are only ever
  reached via the agentic retest — unchanged and safe.
- Surfacing: the retest-result filter (`category`-style) and the "Still vulnerable"
  view already built light up immediately from cheap replays.

## 9. Flow (tiered retest)

```
retest(finding):
  if replay_eligible(finding):
      r = replay(finding)              # cheap, parallel, no LLM
      if r == REPRODUCED:  -> verdict=reproduced; done
      # DEFER on fail/ambiguous — never "fixed" here
  agentic_retest(finding)              # LLM, gated by retestSem, as today
```

Net effect: the still-vulnerable backlog (what you send back to the teams) is
confirmed cheaply and at scale; the expensive LLM retests are spent only on the
ambiguous "looks fixed" cases — which is exactly where judgment is needed.

## 10. Rollout

- **Phase 0:** add `kind` to `finding_retests`; no behavior change.
- **Phase 1:** replay engine for single-request HTTP findings; wire the tiered flow
  behind a flag (`ARTEX_RETEST_REPLAY=on`). Replay confirms `reproduced` only;
  everything else escalates. Add `ARTEX_REPLAY_CONCURRENCY`.
- **Phase 2:** per-finding PoC snapshot + stored assertion (decouple from live
  bindings); short multi-request sequences; a "re-run PoC" action on the finding.
- **Phase 3 (maybe):** PoC authoring/editing, scheduled full-corpus replays.

## 11. Risks & safeguards

| Risk | Safeguard |
|---|---|
| **False "fixed"** on drift/WAF/relocation | Replay never emits `fixed`; always escalates on non-reproduction. |
| Out-of-scope / unauthorized replay | Same egress-scope + target gate as agents; out-of-scope → `inconclusive`. |
| Hammering a client target | Replay honors the stealth cadence; separate, tunable concurrency. |
| Stale auth/CSRF/nonce → false non-repro | Replayed with the recorded body, but a stale nonce just changes the response → mismatch → escalate to the agent. Never a false "fixed". |
| Replaying a destructive POST/PUT proof | Same request the agentic retest re-runs, under the same egress scope + target gate + stealth cadence; all behind `ARTEX_RETEST_REPLAY` (off by default). Bodies over 1 MiB escalate. |
| Env drift (data reset, cert) reads as fixed | Can't — replay never concludes fixed; ambiguous → escalate. |
| PoC rot as app changes | Escalation catches it; phase-2 stored assertions make rot visible. |

## 12. Open questions

- Assertion representation: captured marker vs. a small per-type matcher library?
- Do we re-replay on a schedule (nightly corpus sweep), or only on demand / on the
  existing "Retest selected" action?
- Should a `reproduced` replay still *optionally* kick a light agentic confirm for
  high-severity findings before notifying a team?
- How to present a replay vs. agentic verdict in the retest history without clutter.
