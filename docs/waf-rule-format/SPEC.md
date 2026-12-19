# WAFIR 0.1 — WAF Intermediate Representation

**Status:** Working Draft. The name *WAFIR* and the `0.1` format are provisional and may
change incompatibly before `1.0`. Normative for implementers who choose to interoperate now.

WAFIR is a small, portable, **agent-native** interchange format for a single WAF detection
rule synthesized from a *proven* exploit. One WAFIR document describes one detection — a
scoped, class-aware match — together with the evidence, provenance, and lifecycle a
consuming agent needs to **trust and deploy it without a human in the loop**, and then
compile it to whatever WAF the consumer runs (Cloudflare, AWS WAF, Azure Front Door / App
Gateway, F5, ModSecurity/Coraza, …).

The format comes first and the vendors second, on purpose: anyone's agent can read a WAFIR
document, re-prove it, and produce an outcome for their own WAF, without agreeing on a
vendor or calling back to the producer.

This document is the prose specification. Two companion artifacts are **co-normative**:

- **`wafir-0.1.schema.json`** — the JSON Schema (draft 2020-12). It defines the structural
  grammar: required fields, enums, patterns. A document that does not validate against it is
  not a WAFIR 0.1 document.
- **The reference implementation** (`wafir/` Go package) — the executable semantics for the
  parts a schema cannot express: canonicalization, identifier derivation, signing, and —
  the conformance oracle — *evaluation*. Where this prose and the reference implementation
  appear to disagree about an evaluation result, the conformance vectors
  (`wafir/testdata/vectors/`) decide.

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be
interpreted as in RFC 2119.

---

## 1. Design goals

1. **Portable.** The `detection` object is the only part a target WAF needs. It is
   vendor-neutral; a per-vendor adapter compiles it. Everything else in the document exists
   so that *trust can travel with the artifact*.
2. **Inert until validated.** A WAFIR document is a claim, not an instruction. A consumer
   that will enforce a rule MUST first re-prove it against the embedded exploit and MUST
   verify its signature. An unvalidated or unsigned rule is a candidate only.
3. **Deterministic.** The identifier, the canonical bytes, and the engine decision for a
   given document are reproducible across producers and languages. Two producers that agree
   on the content emit the same `id` and the same signed bytes.
4. **A compensating control, never a fix.** A WAFIR rule is a *virtual patch*. It never
   flips its source finding to "fixed"; only the finding's own verified remediation retires
   it (`lifecycle.retired_by_remediation_of`).
5. **Agent-legible.** The document is self-describing JSON a model can read and write
   directly, and it can ride inside a human-readable finding report (§9).

---

## 2. Document model

A WAFIR document is a single JSON object. Its structure is defined normatively by
`wafir-0.1.schema.json`; this section summarizes the intent of each top-level section.

| Section | Required | Purpose |
|---|---|---|
| `format_version` | yes | `"0.1"`. A consumer MUST reject a version it does not understand rather than guess. |
| `id` | yes | Stable identifier, **derived** (§4), `^wafir-[0-9a-f]{8,}$`. |
| `detection` | yes | The portable match — the only part a WAF needs. |
| `source` | yes | The finding and the embedded proof exploit (the true-positive oracle). |
| `validation` | no | Deterministic engine evidence. Absent/stale ⇒ candidate only. |
| `lifecycle` | yes | Virtual-patch framing, severity, status, review/expiry. |
| `provenance` | yes | Producer identity and the signature over the canonical form. |
| `targets` | no | Optional pre-compiled vendor outputs, under an `x-` namespace. A cache only. |
| `$schema` | no | Optional pointer to the schema, for tooling. |

### 2.1 `detection` — the portable match

`detection` targets the **vulnerability class at its injection point**, never the literal
PoC bytes. A rule that matches the exact proof payload is worthless (one mutation evades
it); a rule that matches the *mechanism* at the *proven parameter* is a virtual patch.

- `class` — the finding's vulnerability class token (`sqli`, `xss`, `idor`, `ssrf`, `rce`,
  `lfi`, `path_traversal`, …).
- `match_location` ∈ {`query`, `header`, `body`, `path`, `cookie`, `method`, `any`} and the
  optional `parameter` — *where* to look.
- `operator` ∈ {`regex`, `contains`, `equals`, `begins_with`, `ends_with`, `detect_sqli`,
  `detect_xss`} and `pattern` — *what* to match. The `detect_*` operators map to
  libinjection-backed primitives where the target supports them (ModSecurity
  `@detectSQLi`/`@detectXSS`, AWS WAF SQLi/XSS match statements); `pattern` carries the
  portable regex fallback for targets that do not.
- `transformations` — ordered preprocessing applied before the match, to resist trivial
  evasion (`url_decode_uni`, `html_entity_decode`, `lowercase`, …).
- `scope` — narrows the rule to the exact surface it was proven on (`host`, `path` +
  `path_match`, `method`) so it never over-blocks. An empty scope is a site-wide match and
  is **discouraged**.
- `action` ∈ {`block`, `log`, `challenge`} — what a deploying WAF does on a match.

### 2.2 `source` — the proof

`source.exploit` is the **true-positive oracle**: the `request` that fired and the
`response_signal` that confirmed it, plus a `traffic_hash` (`sha256:` of the canonical proof
request) so the exploit is tamper-evident. This is what a consumer replays to re-prove the
rule. `finding_ref` and `producer_instance` are provenance only — a consumer MUST NOT
resolve `finding_ref` as a local identifier.

### 2.3 `validation` — engine evidence

Deterministic evidence produced by running the rule in an engine the producer controls:
`true_positive.blocked` (did it block the proof — MUST be true for a validated rule),
`false_positive` counts against recorded benign traffic for the surface, and an optional
`bypass_resistance` red-team score. **Absent or stale `validation` means the rule is a
candidate**; it does not make the rule safe to enforce on the producer's word.

### 2.4 `lifecycle` and `provenance`

`lifecycle.kind` is the constant `virtual_patch`. `status` moves
`candidate → validated → deployed → retired`. `provenance` names the producer and carries
the signature (§5).

### 2.5 What WAFIR can and cannot represent

WAFIR represents exactly one kind of defense: **a match on attacker-controlled request content at a
known injection point.** A vulnerability is *representable* iff its exploit can be caught by
inspecting the request (a parameter, header, cookie, path or body) with the operators and
transformations in §2.6. That covers the injection-style classes — reflected/stored **XSS**,
**SQLi**, **command / code injection**, **path traversal** / **LFI**, header, template and
server-side-template injection, and the subset of **SSRF** where the attack value is a recognizable
pattern in a request field.

Many serious classes are **not** representable this way, because the malicious request is
*well-formed and authorized-looking* and only its context makes it an attack:

- **IDOR / BOLA** and **broken access control** — a valid request for an object the caller should
  not reach. Nothing in the bytes distinguishes it from a legitimate request.
- **Authentication / session flaws** — a valid credential or token used in the wrong context.
- **Business-logic and workflow abuse**, **race conditions**, and **SSRF** where the payload is a
  legitimate URL to an internal host.

For a non-representable class a producer **MUST NOT** emit a WAFIR rule that appears to mitigate the
finding: a content match that "sort of" fits either over-blocks real traffic or gives false
assurance. Omit WAFIR for these findings.

This boundary is **self-enforcing**, which is why the format does not police `class` directly. The
consumer algorithm (§6) requires a rule to re-block its own proof **and** pass benign traffic for the
surface; a rule invented for a non-representable class cannot satisfy both, because its proof request
is byte-indistinguishable from the benign baseline. `detection.class` is the finding's label, not a
promise of representability — the re-proof is the promise.

### 2.6 Operator and transformation semantics (normative)

So that two independent adapters compile the same `detection` to the same behavior, the following
are **normative**. The *subject* of a match is the value at `match_location`(+`parameter`) after all
`transformations` are applied, **in array order, left to right**. The operator then tests the
transformed subject.

**Transformations** — applied before the operator, in the listed order; each is applied once (decoding
is not recursively re-applied):

| token | effect |
|---|---|
| `none` | identity (a no-op; meaningful only as the sole entry) |
| `url_decode` | percent-decode `%XX` |
| `url_decode_uni` | percent-decode including `%uXXXX` |
| `html_entity_decode` | decode HTML entities (`&lt;`, `&#60;`, …) |
| `lowercase` | ASCII-lowercase |
| `compress_whitespace` | collapse runs of whitespace to a single space |
| `remove_nulls` | strip NUL bytes |
| `base64_decode` | Base64-decode the subject |
| `js_decode` | decode JavaScript escapes (`\xNN`, `\uNNNN`, …) |
| `normalize_path` | resolve `.` / `..` and collapse `//` in a path |

A target that lacks an exact equivalent for a transformation **MUST** substitute its closest decode
with the same intent (the goal is to defeat the *same* evasions) and **MUST NOT** silently skip one,
because skipping changes what the operator sees.

**Operators** — tested against the transformed subject:

| operator | semantics |
|---|---|
| `regex` | `pattern` is a regular expression, matched unanchored and **case-sensitive** unless the pattern opts in with `(?i)` |
| `contains` | subject contains `pattern` as a substring (case-sensitive) |
| `equals` | subject equals `pattern` exactly |
| `begins_with` / `ends_with` | subject has `pattern` as a prefix / suffix |
| `detect_sqli` | a libinjection-SQLi–equivalent classifier; on a target without one, fall back to `pattern` as a `regex` |
| `detect_xss` | a libinjection-XSS–equivalent classifier; same fallback |

Two consequences every adapter **MUST** honor:

1. **Matching is case-sensitive by default.** To match case-insensitively, include a `lowercase`
   transformation and write `pattern` in lowercase — do not rely on an operator flag a target may
   lack.
2. **`pattern` is portable regex.** Write it in the **RE2 common subset** — no backreferences, no
   lookaround — so it compiles unchanged across Coraza, AWS WAF, Cloudflare and the rest. A producer
   that needs a construct outside that subset should express the match with transformations plus a
   simpler operator instead.

The reference engine (OWASP Coraza, §7) is the oracle for every operator and transformation above;
where this table and the reference engine could differ for a given input, the conformance vectors
(§8) decide.

---

## 3. Canonicalization

Several operations need a single, reproducible byte sequence for a document or a part of
one. WAFIR uses **RFC 8785 JSON Canonicalization Scheme (JCS)**: UTF-8, lexicographically
sorted object keys, no insignificant whitespace, canonical number forms.

- **Canonical document** — the JCS form of the whole document with
  `provenance.signature.value` set to the empty string. This is what is signed and verified
  (§5).
- **Canonical identity** — the JCS form of the two-member object `{ "detection": …,
  "source": … }`. This is what the identifier is derived from (§4).

Because JCS is deterministic, field order in a producer's output is irrelevant.

## 4. Identifier derivation

```
id = "wafir-" + lowerhex( SHA-256( canonical_identity ) )[0:12]
```

The identifier depends **only** on `detection` and `source`, so the same exploit and the
same derived match yield the same `id` across producers (enabling de-duplication), while
re-labelling severity, re-signing, or changing provenance does **not** change it. A consumer
MUST treat a document whose stored `id` does not equal the derived value as malformed.

## 5. Signing and verification

A producer that wants its rules enforced signs the **canonical document** (§3) with
Ed25519 (`ecdsa-p256` reserved) and records the result in `provenance.signature`:
`algorithm`, an opaque `public_key_id`, and the base64 `value`.

WAFIR deliberately carries **no key distribution of its own.** The `public_key_id` is a
label a consumer resolves out of band against keys it has chosen to trust; trust in a key is
the deploying organization's policy, not a property of the format.

A consumer that will **enforce** a rule:

- MUST verify the signature against a key it trusts. An unsigned rule is not "valid by
  default" — verification is mandatory, and `absent signature` ⇒ refuse to enforce.
- Verification establishes **integrity and authorship only.** It does **not** establish that
  the rule blocks the exploit. For that, the consumer re-runs evaluation (§6).

## 6. The consumer algorithm (inert-until-validated)

A conforming consumer that receives a WAFIR document and intends to deploy it MUST, in order:

1. **Parse** strictly: reject unknown fields and any document that fails the JSON Schema.
2. **Check the identifier** (§4) and the `traffic_hash` of the proof request.
3. **Verify the signature** (§5) against a trusted key, if it will enforce.
4. **Re-prove** the rule locally: compile `detection` to its own engine and confirm it
   blocks `source.exploit.request`. A rule that cannot block its own proof MUST NOT be
   enforced, regardless of a valid signature or a producer's `validation` block.
5. **Deploy in shadow first.** Unless an operator has explicitly opted into immediate
   blocking, a newly deployed rule SHOULD start at `action: log` (shadow) and be promoted to
   `block` only after it has run clean against live benign traffic for the surface.
6. **Never** change the state of any finding on the basis of a WAFIR rule. A virtual patch
   mitigates; it does not remediate.

Step 4 is the crux: because the proof travels with the rule, trust is **re-derivable**, not
asserted. A consumer never has to believe the producer.

## 7. Compilation targets and the reference engine

The `detection` object is compiled to each target WAF's dialect by a per-vendor adapter.
The **reference engine is OWASP Coraza** (the Go ModSecurity port): the reference
implementation renders `detection` to ModSecurity SecLang and evaluates requests through
Coraza. Coraza is the **conformance oracle** — the `blocked` result it returns for a
`(rule, request)` pair is the correct answer that every other engine and adapter is measured
against on the shared vectors (§8). "Validate once in the reference engine, compile many" is
the model: the portable `detection` is proven once here, then translated outward.

Adapters for specific cloud WAFs (Cloudflare, AWS WAF, Azure, F5) are **out of scope for
this phase**; they are unit-tested compile targets layered on the same `detection` object
and do not change the format.

## 8. Conformance

An implementation in any language is **conforming** iff:

- it accepts every document the reference accepts and rejects every one it rejects (parse +
  schema + identifier + signature), and
- for every probe in every shared conformance vector, its engine returns the **same
  `blocked` decision** the vector records.

The vectors live in `wafir/testdata/vectors/` as self-contained, signed documents plus
labelled probes (the proof, attack variants that MUST block, and benign / off-scope requests
that MUST pass). They are signed with a fixed, **public, non-secret** test key published
alongside them; that key is for reproducing vector signatures only and MUST NOT sign a real
rule. Vectors are regenerated deterministically (frozen clock + fixed key) so they are
byte-stable across runs.

## 9. Embedding WAFIR in a host document

A WAFIR document is JSON, but it is often delivered **inside** a human-readable artifact —
most importantly a finding's exported Markdown report, where the rule is part of the issue's
*outcome* (the mitigation the tester can hand to whoever runs the WAF). WAFIR defines one
embedding convention so an agent can extract the rule from such a carrier unambiguously.

**Convention.** Embed the document as a single fenced code block whose info string is
`wafir` (optionally `wafir json`), containing exactly one WAFIR JSON document:

~~~markdown
## Mitigation — virtual patch (WAFIR)

This finding ships with a portable WAF rule synthesized from the confirmed exploit. It is a
compensating control, not a fix: deploy it in shadow, then block, and retire it once the
underlying issue is remediated.

```wafir
{
  "format_version": "0.1",
  "id": "wafir-2c72b22bb625",
  "detection": { "...": "..." },
  "source": { "...": "..." },
  "lifecycle": { "kind": "virtual_patch", "status": "validated" },
  "provenance": { "...": "..." }
}
```
~~~

Rules for producers and consumers:

- **One document per block.** A `wafir`-tagged fence MUST contain exactly one WAFIR JSON
  document. A carrier MAY contain several such blocks (several findings, several rules).
- **The fence is a carrier, not a trust boundary.** Extraction does not confer trust: a
  consumer that lifts a document out of a host file MUST still run the full consumer
  algorithm (§6), signature and re-proof included. Surrounding prose is untrusted narration.
- **Round-trip.** The embedded JSON is the same document that would be delivered standalone;
  nothing about it depends on the carrier. Extract the fence content and it parses as-is.
- **Discovery.** An agent scanning a report for mitigations finds every rule by locating
  `wafir`-tagged fences; it MUST NOT infer a WAFIR document from an untagged JSON block.

This lets a finding's exported `.md` carry its own virtual patch: the producing instance
writes the rule into the outcome section, and any downstream agent — or a different ARTEX
instance importing the finding — extracts and re-proves it without a side channel.

> Wiring WAFIR into ARTEX's own finding export/import is a later product-integration phase.
> This spec defines only the portable convention so the carrier is interoperable from day one.

## 10. Versioning

`format_version` is the contract. `0.x` is pre-stability: any `0.(x+1)` MAY change
incompatibly, and a consumer MUST reject a `format_version` it does not implement rather than
best-effort parse it. From `1.0`, additive changes keep the major version; a consumer MUST
ignore unknown `x-` namespaced members in `targets` and MUST NOT ignore unknown members
elsewhere (the schema is `additionalProperties: false` outside `targets`).

## 11. Security considerations

- **A rule is attacker-reachable content.** Producers synthesize the match from a proof, but
  a consumer MUST NOT treat any field as an instruction to itself — only as data to validate
  and compile. The embedded exploit request is live attack traffic; handle it as such.
- **Signatures bound integrity, not quality.** A validly signed rule from a trusted producer
  can still over-block; shadow-first deployment (§6.5) and the `false_positive` evidence
  exist for this reason.
- **Identifier collisions.** The `id` is a truncated hash for readability; consumers that
  index rules MUST tolerate (rare) truncated-prefix collisions by comparing the full
  canonical identity, not the `id` alone.
- **Over-blocking as denial of service.** A `scope`-less rule, or one compiled with a
  broadened pattern, can take down legitimate traffic. The scope is proven, narrow, and part
  of the signed content for this reason.

## 12. Licensing note

The WAFIR **format** — this spec, the JSON Schema, and the conformance vectors — is intended
to be freely implementable by anyone, so that other tools and agents can produce and consume
rules. The ARTEX **reference implementation** is licensed under the repository's license.
The precise license split for the spec/schema/vectors is an open decision tracked outside
this document; until it is settled, treat the format as a working draft published for
interoperation feedback, not as a finalized standard.
