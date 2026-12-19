// Package wafir is the reference implementation of WAFIR (WAF Intermediate
// Representation) — a portable, agent-native interchange format for a single WAF
// detection rule synthesized from a proven exploit.
//
// The format is defined normatively by docs/waf-rule-format/SPEC.md and the JSON
// Schema docs/waf-rule-format/wafir-0.1.schema.json; this package is the executable
// reference semantics for it: parse/validate, canonicalize (RFC 8785 JCS) for the id
// and the signature, sign/verify (ed25519), render to ModSecurity SecLang, and — the
// conformance oracle — evaluate a rule against an HTTP request with Coraza (the
// reference engine). Any other implementation, in any language, is conforming iff it
// agrees with this package on the shared conformance vectors.
//
// WAFIR is a compensating control (a virtual patch), never a fix: nothing here flips a
// finding's state, and a consumer treats a rule as inert until it re-validates it from
// the embedded proof (see Evaluate) and verifies its signature.
package wafir

// FormatVersion is the only format version this reference implements.
const FormatVersion = "0.1"

// SchemaURL is the canonical $id of the WAFIR 0.1 JSON Schema; produced rules point their
// optional $schema at it so any agent can locate the normative schema.
const SchemaURL = "https://linminer.github.io/ARTEX070/waf-rule-format/wafir-0.1.schema.json"

// Rule is one WAFIR document. Field order here is irrelevant to the wire form: the
// canonical form (CanonicalJSON) re-serializes with sorted keys per RFC 8785.
type Rule struct {
	Schema        string      `json:"$schema,omitempty"`
	FormatVersion string      `json:"format_version"`
	ID            string      `json:"id"`
	Detection     Detection   `json:"detection"`
	Source        Source      `json:"source"`
	Validation    *Validation `json:"validation,omitempty"`
	Lifecycle     Lifecycle   `json:"lifecycle"`
	Provenance    Provenance  `json:"provenance"`
	// Targets holds optional pre-compiled vendor outputs under an x- namespace (e.g.
	// "x-cloudflare"). The canonical form stays vendor-neutral; these are a cache only.
	Targets map[string]any `json:"targets,omitempty"`
}

// Detection is the portable match — the only part a target WAF needs. It targets the
// vulnerability class at its injection point, never the literal PoC payload.
type Detection struct {
	Class           string   `json:"class"`
	MatchLocation   string   `json:"match_location"`
	Parameter       string   `json:"parameter,omitempty"`
	Operator        string   `json:"operator"`
	Pattern         string   `json:"pattern"`
	Transformations []string `json:"transformations,omitempty"`
	Scope           *Scope   `json:"scope,omitempty"`
	Action          string   `json:"action"`
}

// Scope narrows a rule to the exact surface it was proven on so it never over-blocks.
type Scope struct {
	Host      string `json:"host,omitempty"`
	Path      string `json:"path,omitempty"`
	PathMatch string `json:"path_match,omitempty"`
	Method    string `json:"method,omitempty"`
}

// Source records where the rule came from and the exploit that justifies it. The
// embedded proof is the true-positive oracle a consumer re-validates against.
type Source struct {
	FindingRef       string  `json:"finding_ref,omitempty"`
	ProducerInstance string  `json:"producer_instance,omitempty"`
	Exploit          Exploit `json:"exploit"`
}

// Exploit is the proven attack: the request that fired and the signal that confirmed it.
type Exploit struct {
	Request        ProofRequest    `json:"request"`
	ResponseSignal *ResponseSignal `json:"response_signal,omitempty"`
	TrafficHash    string          `json:"traffic_hash"`
}

// ProofRequest is the recorded exploit request. BodyB64 is base64; size-capped by the producer.
type ProofRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
}

// ResponseSignal is what proved the exploit fired.
type ResponseSignal struct {
	Status   int    `json:"status,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// Validation is deterministic evidence that the rule works, produced by the reference
// engine. Absent or stale means the rule is a candidate only; a consumer MUST NOT
// enforce an unvalidated rule — it re-validates from Source.Exploit first.
type Validation struct {
	Engine           string            `json:"engine"`
	EngineVersion    string            `json:"engine_version,omitempty"`
	Ruleset          string            `json:"ruleset,omitempty"`
	TruePositive     TruePositive      `json:"true_positive"`
	FalsePositive    FalsePositive     `json:"false_positive"`
	BypassResistance *BypassResistance `json:"bypass_resistance,omitempty"`
	ValidatedAt      string            `json:"validated_at"`
}

// TruePositive records whether the rule blocked the embedded proof request. Must be true for a validated rule.
type TruePositive struct {
	Blocked   bool   `json:"blocked"`
	ProofHash string `json:"proof_hash,omitempty"`
}

// FalsePositive records how the rule behaved against recorded benign traffic for the surface.
type FalsePositive struct {
	BenignSamples int     `json:"benign_samples"`
	Blocked       int     `json:"blocked"`
	Rate          float64 `json:"rate"`
}

// BypassResistance is the optional red-team score: of N exploit mutations, how many the rule still caught.
type BypassResistance struct {
	MutationsTested int     `json:"mutations_tested"`
	StillBlocked    int     `json:"still_blocked"`
	Score           float64 `json:"score"`
}

// Lifecycle carries the virtual-patch framing. A rule never flips its source finding to
// fixed; the finding's own verified remediation retires the rule.
type Lifecycle struct {
	Kind                   string `json:"kind"`
	Severity               string `json:"severity,omitempty"`
	Confidence             string `json:"confidence,omitempty"`
	CreatedAt              string `json:"created_at,omitempty"`
	ReviewBy               string `json:"review_by,omitempty"`
	RetiredByRemediationOf string `json:"retired_by_remediation_of,omitempty"`
	Status                 string `json:"status"`
}

// Provenance is who produced the rule and the signature over its canonical form.
type Provenance struct {
	Generator        string     `json:"generator"`
	GeneratorVersion string     `json:"generator_version,omitempty"`
	Model            string     `json:"model,omitempty"`
	Signature        *Signature `json:"signature,omitempty"`
}

// Signature is an ed25519/ecdsa signature over the JCS-canonical document with Value cleared.
type Signature struct {
	Algorithm   string `json:"algorithm"`
	PublicKeyID string `json:"public_key_id"`
	Value       string `json:"value"`
}

// Lifecycle kinds, statuses, and the enum vocabularies, kept in one place so the
// validator and the SecLang renderer share one source of truth.
const (
	KindVirtualPatch = "virtual_patch"

	StatusCandidate = "candidate"
	StatusValidated = "validated"
	StatusDeployed  = "deployed"
	StatusRetired   = "retired"
)

// RepresentableClasses are the vulnerability-class tokens WAFIR can express as a request-content
// match (SPEC §2.5). It is ADVISORY: the authoritative representability test is whether the rule
// re-blocks its proof and passes benign traffic (the consumer algorithm). Classes not listed here —
// idor/BOLA, broken access control, auth/session, business logic, race conditions, SSRF-by-URL —
// generally cannot be expressed as a content match, and a producer should omit WAFIR for them
// rather than emit a misleading rule. Validate does NOT reject an unlisted class, because class is a
// label, not a promise; Representable lets a producer check before it bothers synthesizing a rule.
var RepresentableClasses = []string{
	"xss", "sqli", "command_injection", "code_injection", "rce",
	"path_traversal", "lfi", "rfi", "header_injection", "template_injection", "ssti",
}

// Representable reports whether a class token is in the known content-matchable set
// (RepresentableClasses). Advisory only — see that variable's doc.
func Representable(class string) bool { return inSet(class, RepresentableClasses) }

// Enum vocabularies (mirrors the JSON Schema).
var (
	MatchLocations  = []string{"query", "header", "body", "path", "cookie", "method", "any"}
	Operators       = []string{"regex", "contains", "equals", "begins_with", "ends_with", "detect_sqli", "detect_xss"}
	Actions         = []string{"block", "log", "challenge"}
	PathMatches     = []string{"exact", "prefix", "regex"}
	Methods         = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"}
	Transformations = []string{"none", "url_decode", "url_decode_uni", "html_entity_decode", "lowercase", "compress_whitespace", "remove_nulls", "base64_decode", "js_decode", "normalize_path"}
	Statuses        = []string{StatusCandidate, StatusValidated, StatusDeployed, StatusRetired}
)
