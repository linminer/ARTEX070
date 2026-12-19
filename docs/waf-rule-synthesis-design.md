# WAF-rule synthesis from proven exploits — design

Status: **draft / design-only.** No implementation lands with this document; it defines
the format and the plan so the build can be reviewed before it starts (same cadence as
[`corpus-advisor-design.md`](corpus-advisor-design.md)).

## 1. The idea in one line

Every **confirmed finding** in ARTEX already carries the exact bytes that exploited it
(its bound proof traffic), its vulnerability class, and the precise injection point. That
is everything needed to synthesize a **scoped WAF rule that blocks the exploit** — a
*virtual patch* the operator can deploy while they fix the root cause. ARTEX turns each
proof into a shield.

## 2. Why ARTEX is the right place to do this

The hard part of auto-generating a WAF rule elsewhere is reconstructing "what the attack
looks like" from a vulnerability description. ARTEX does not reconstruct it — it
**recorded** it:

- **Bound proof traffic** — the exact request/response that fired, already surfaced by the
  retest replay-first work (`get_finding_retest_context`). This is the true-positive
  oracle: a rule either blocks that request or it does not.
- **`vulnclass`** — the class to target (sqli, xss, idor, ...).
- **`observation_scope`** — host, path, method, parameter, actor; the exact surface, so the
  rule is narrow and does not over-block.
- **Recorded benign traffic** — the task's own non-exploit requests to the same endpoint
  (the retest liveness baseline is one ready source), a false-positive corpus to test the
  rule against.

No other tool in the loop has the exploit, the class, the scope, and a benign corpus in one
place at the moment the finding is confirmed.

## 3. Principles

1. **Rule the class at its scope, not the literal payload.** A rule that string-matches the
   exact PoC (`q=<script>alert(1)</script>`) is worthless — bypassed in seconds. The rule
   targets the *mechanism at the injection point* (script/event-handler/`javascript:`
   patterns in the `q` parameter on `GET /search`), with the literal payload as one witness.
2. **Trust is mechanical, not the model's opinion.** An LLM *drafts* the detection; a
   deterministic engine *judges* it. This is the [blocked-not-clean](../CHANGELOG.md)
   discipline as architecture: a rule is inert until an engine proves it blocks the exploit
   and passes benign traffic.
3. **A virtual patch is never a fix.** The rule is a compensating control. It never flips
   its source finding to `fixed` (that stays the retest's job, replay-first); the finding's
   own verified remediation retires the rule. It carries a suggested review/expiry.
4. **Portable by construction.** One neutral rule, compiled to any WAF — because no
   vendor-neutral WAF rule standard exists to adopt (see §6).

## 4. The format: WAFIR — WAF Intermediate Representation (working title)

No universal, vendor-neutral WAF rule standard exists. OWASP CRS / ModSecurity SecLang is
the nearest *de facto* lingua — it runs natively on ModSecurity, Coraza, nginx, Apache, and
the managed rulesets on Azure App Gateway, Google Cloud Armor and most appliances are
CRS-derived — but it does **not** reach Cloudflare (wirefilter), AWS WAF (JSON statements)
or Azure Front Door. So we define a thin neutral interchange format and compile outward.
Sigma (SIEM) and Snort/Suricata (IDS) are the precedent: one portable rule, many backend
compilers. WAF simply never got one.

**WAFIR** (WAF Intermediate Representation) is a small JSON document — schema:
[`waf-rule-format/wafir-0.1.schema.json`](waf-rule-format/wafir-0.1.schema.json), worked
example:
[`waf-rule-format/example-reflected-xss.wafir.json`](waf-rule-format/example-reflected-xss.wafir.json).

### 4.1 Why agent-to-agent changes the format

If a human consumes the rule, it needs only the match logic — a person reads, judges, and
pastes it into their WAF. If an **agent** consumes it — one that will *auto-deploy* a rule
that blocks production traffic — the format must carry everything that agent needs to
**trust and act without a human**. That is five sections, not one:

1. **`detection`** — the portable match (location, parameter, class, operator, pattern,
   transformations, scope, action). The *only* part a target WAF needs; adapters compile it.
2. **`source`** — the finding reference and the **embedded proof exploit** (the request that
   fired, the response signal, a tamper-evident hash). Lets a consuming agent *re-derive and
   re-validate* the rule rather than trust a claim.
3. **`validation`** — deterministic evidence: blocks the proof (true positive), passed N
   benign samples with a measured false-positive rate, optional bypass-resistance score, and
   which engine/version produced the verdict.
4. **`lifecycle`** — `kind: virtual_patch`, severity, confidence, suggested `review_by`, the
   finding whose remediation retires it, and a status (`candidate` → `validated` →
   `deployed` → `retired`). The honesty is in the schema, not bolted on.
5. **`provenance`** — producer, optional model, and a **signature** over the canonical form.

With those five, the format is **self-authenticating and self-validating**: a blue-team
agent can accept a rule from a red-team agent it has never met, re-run the embedded proof
through its own Coraza, confirm the true-positive and false-positive locally, verify the
signature against a trusted key, and *then* enforce — zero humans, full trust.

### 4.2 Mechanics

- **JSON, JSON-Schema'd, versioned** (`format_version`); YAML acceptable for human
  authoring. A consumer MUST reject an unknown `format_version` rather than guess.
- **Canonical, signable serialization.** The signed payload is RFC 8785 (JCS) over the whole
  document with `provenance.signature.value` cleared. Two agents emit byte-identical rules
  from the same intent; the `id` is derived from a hash of the canonical `detection`+`source`
  so the same exploit yields the same id across producers (natural de-duplication).
- **Neutral core + `x-vendor` extension namespace** under `targets` for optional
  pre-compiled outputs and per-vendor overrides, forward-compatible.
- **Narrow on purpose.** The format expresses a scoped class-match + action — the common
  denominator every cloud WAF already speaks. It is not a general rule language; SecLang is
  the only superset, and we emit *into* it, never parse *out of* it (see §6).

## 5. Generation

Input: a confirmed finding with bound proof traffic. Pipeline:

1. **Extract** `vulnclass`, `observation_scope`, and the proof request/response.
2. **Draft** the `detection` with the decision model — a scoped, class-aware pattern (not the
   literal payload), choosing `operator`/`transformations` to resist trivial evasion. The
   model only drafts; it never self-certifies.
3. **Validate** (§7). If the draft fails (misses the proof, or over-blocks benign traffic),
   iterate up to a small bound, else record the gap and leave the rule a `candidate`.
4. **Sign** the canonical form and emit the WAFIR document.

Default-off, like the corpus work. It runs on an already-confirmed finding, so it never
changes scope, suppresses, or registers anything.

## 6. Portability: a neutral IR, with SecLang as the validation anchor

Why a neutral IR rather than "just use SecLang as the format": SecLang is a *superset* —
stateful, chained, phase-based, near-Turing-complete. Compiling that **down** to a simple
cloud match-rule means parsing and subsetting SecLang, which is painful. Going the other way
is easy: the IR sits at the altitude of the simplest common denominator (a scoped match +
action), which is exactly what every cloud WAF expresses, and SecLang is just one more emit
target — a superset we write **into**.

**Validate once, compile many.** Validation is only deterministic against an engine we run
in-process — **Coraza** (OWASP's Go port of ModSecurity; ARTEX is Go). So:

1. Emit the IR to **SecLang**, validate in Coraza (blocks the proof, passes benign traffic).
2. The IR's semantics are now *proven* via its SecLang form.
3. Emit the *same validated IR* to each vendor through a **unit-tested adapter**.

A consumer never needs a live Cloudflare tenant to trust the Cloudflare rule: trust lives on
the IR, and the adapter only has to be a faithful translation — which is a unit test.

### 6.1 Compile targets (tiers)

- **Tier 1:** SecLang/Coraza (canonical + validator), **Cloudflare** (wirefilter), **AWS
  WAF v2** (JSON statements), **Azure Front Door** (match-condition JSON).
- **Tier 2:** **F5** (NGINX App Protect policy JSON; BIG-IP ASM policy), **Azure App
  Gateway** and **Google Cloud Armor** (near-free via CRS), **Fastly/Signal Sciences**,
  **Akamai**.
- **Tier 3:** Imperva, FortiWeb, Barracuda, Radware, Wallarm, and mesh/gateway targets
  (Envoy/Istio/HAProxy/nginx/Traefik/Caddy) — mostly free via Coraza/SecLang.

Note: **AWS Shield is DDoS (L3/L4), not a WAF** — the exploit-blocking target on AWS is AWS
WAF. **Azure** has two WAF products (Front Door, global edge; Application Gateway, regional,
CRS-based). CRS is the center of gravity: a well-formed SecRule maps to the CRS-derived
targets nearly for free; the genuinely bespoke adapters are Cloudflare, AWS WAF, Azure Front
Door, and F5.

## 7. Validation loop (the trust engine)

In-process, deterministic, no sandbox container:

- **True positive** — replay `source.exploit.request` through the candidate rule in Coraza →
  MUST be interrupted (blocked). A rule that fails this is discarded.
- **False positive** — replay a sample of the task's recorded benign traffic for the surface
  → MUST pass. `false_positive.rate` must be 0 for a deploy-ready rule.
- **Bypass resistance (optional, Phase 2)** — a worker mutates the exploit (encoding, case,
  alternate payloads); the rule is scored on how many mutations it still catches. This is the
  red-team/blue-team loop, and ARTEX's agents already do the red-team half.

Only a rule at TP = blocked and FP = 0 becomes `validated`; everything below is surfaced as a
gap, the same spirit as the coverage ledger. The verdict is mechanical; the model's draft is
never trusted on its own word.

## 8. Security model (the format is an attack surface)

If agents both **create** and **consume** these rules, a malicious or hallucinated rule is a
primitive: a **denial of service** (block everything matching `/login`) or a **false
blanket** (a rule that *looks* like it stops SQLi and does not — the 403-isn't-clean lie
shipped as a security control). The format defuses this by making trust travel with the
artifact:

- A rule is **inert until validated**. A conforming consumer **refuses to enforce** a rule
  that is unsigned, or whose embedded proof it cannot re-block locally. It re-validates from
  `source.exploit` before it enforces — it never takes `validation` on faith across a trust
  boundary.
- **Signed provenance.** A consumer that will enforce MUST verify `provenance.signature`
  against a trusted key. Unsigned rules may be inspected, never auto-deployed.
- **Start in shadow.** Default deployments begin at `action: log` (detection-only) and are
  promoted to `block` only after the consumer's own FP observation window is clean.

This is the blocked-not-clean discipline elevated from a function to a protocol.

## 9. Delivery phases

- **Phase 1 — advisory, default-off.** For a confirmed finding with bound proof traffic:
  generate a WAFIR document + a SecLang rendering, validate in-process (TP on the proof, FP
  on benign corpus), and surface it as a **Mitigation** artifact on the finding (a tab beside
  PoC and remediation) with the plain-English rationale. Export only — no proxy, no deploy.
  High value, low blast radius. Ships the schema, the generator, the Coraza validator, and
  the SecLang + one cloud adapter (Cloudflare).
- **Phase 2 — fan-out + rigor.** The remaining Tier-1/Tier-2 adapters, the bypass-resistance
  red-team score, a company-level **rule-pack** export for all confirmed findings, and rule
  signing + a consumer-side verification/re-validation library (the agent interop contract).
- **Phase 3 — inline (separate product).** The article's Layer-2 reverse proxy / sidecar that
  hot-loads validated rules in shadow then enforce. A deployed data-plane component — kept out
  of the pentest engine, as flagged in the architecture review.

## 10. Agent interoperability

- **Producer contract:** emit a signed, validated WAFIR document per confirmed finding.
- **Consumer contract:** verify signature → re-validate from embedded proof → compile to the
  local WAF → deploy in shadow → promote. A reference consumer library ships in Phase 2.
- **Surface:** expose generate / validate / compile as an MCP tool surface so any agent can
  call them, not just ARTEX workers.

## 11. Licensing (decide up front)

A standard dies under copyleft — nobody adopts an interchange format whose spec and schema
are AGPL. To let the format spread while ARTEX's implementation stays AGPL, split them:
**the WAFIR spec + JSON Schema under a permissive/CC license, the reference implementation
(generator, Coraza validator, adapters) under AGPL.** This is a deliberate departure from the
fork's all-AGPL posture and must be decided before the schema is published, not discovered
later.

## 12. Open decisions

1. **Name.** WAFIR is a working title.
2. **First cloud adapter** alongside SecLang in Phase 1 — Cloudflare (assumed here) vs AWS WAF.
3. **Signing key management** — where the producer's signing key lives and how a consumer
   pins trusted producers.
4. **Benign corpus selection** — which recorded traffic counts as the FP corpus for a surface
   (liveness baseline only, vs all recorded 2xx traffic to the path).
5. **Spec license** — confirm the permissive-spec / AGPL-impl split (§11).

## 13. What this is not

- Not a fix. A WAFIR rule never flips a finding to `fixed`.
- Not inline enforcement (that is Phase 3, a separate product).
- Not a general WAF rule language — it expresses a scoped class-match, nothing more.
