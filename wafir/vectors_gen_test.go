package wafir

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// conformanceKeySeed is a FIXED, PUBLIC, non-secret ed25519 seed used only to sign the
// conformance vectors so their signatures are reproducible. It is not a trust anchor and
// must never be used to sign a real deployed rule.
var conformanceKeySeed = []byte("wafir-conformance-vectors-seed!!") // 32 bytes

func conformanceKey() (ed25519.PrivateKey, string) {
	priv := ed25519.NewKeyFromSeed(conformanceKeySeed)
	return priv, "wafir-test-key-1"
}

// ConformancePublicKeyB64 is the base64 public key matching conformanceKeySeed, exported so
// the conformance runner (and other languages' runners) can verify the vector signatures.
func ConformancePublicKeyB64() string {
	priv := ed25519.NewKeyFromSeed(conformanceKeySeed)
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// vectorProbe pairs a request with the decision the reference engine must return.
type vectorProbe struct {
	Desc          string       `json:"desc"`
	Request       ProofRequest `json:"request"`
	ExpectBlocked bool         `json:"expect_blocked"`
}

// vectorFile is the on-disk conformance vector: a complete, signed WAFIR rule plus probes.
type vectorFile struct {
	Name         string        `json:"name"`
	Note         string        `json:"note"`
	PublicKeyB64 string        `json:"public_key_b64"`
	Rule         *Rule         `json:"rule"`
	Probes       []vectorProbe `json:"probes"`
}

// TestGenerateVectors is a golden-file generator, not an assertion. It is skipped unless
// WAFIR_GEN=1 so a normal `go test` never rewrites the vectors; run it to regenerate them
// after an intentional format change:
//
//	WAFIR_GEN=1 go test ./wafir/ -run TestGenerateVectors
func TestGenerateVectors(t *testing.T) {
	if os.Getenv("WAFIR_GEN") != "1" {
		t.Skip("set WAFIR_GEN=1 to (re)generate conformance vectors")
	}
	// Freeze the producer clock so regenerating yields byte-identical vectors.
	nowRFC3339 = func() string { return "2026-12-19T00:00:00Z" }
	priv, keyID := conformanceKey()

	for _, v := range buildVectors(t, priv, keyID) {
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("%s: marshal: %v", v.Name, err)
		}
		path := filepath.Join("testdata", "vectors", v.Name+".json")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatalf("%s: write: %v", v.Name, err)
		}
		t.Logf("wrote %s", path)
	}
}

func buildVectors(t *testing.T, priv ed25519.PrivateKey, keyID string) []vectorFile {
	t.Helper()
	mk := func(in NewInput, validate bool) *Rule {
		r, err := NewRule(in)
		if err != nil {
			t.Fatalf("NewRule: %v", err)
		}
		if validate {
			if err := RunValidation(r); err != nil {
				t.Fatalf("RunValidation: %v", err)
			}
		}
		if err := SignRule(r, priv, keyID); err != nil {
			t.Fatalf("SignRule: %v", err)
		}
		return r
	}

	var out []vectorFile
	pub := ConformancePublicKeyB64()

	// 1. Reflected XSS in a query parameter, scoped to the proven host+path.
	xss := mk(NewInput{
		Detection: Detection{
			Class:           "xss",
			MatchLocation:   "query",
			Parameter:       "q",
			Operator:        "detect_xss",
			Pattern:         "libinjection:xss",
			Transformations: []string{"url_decode_uni", "html_entity_decode"},
			Scope:           &Scope{Host: "shop.example.com", Path: "/search", PathMatch: "exact", Method: "GET"},
			Action:          "block",
		},
		Exploit: Exploit{
			Request: ProofRequest{
				Method:  "GET",
				URL:     "https://shop.example.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
				Headers: map[string]string{"Host": "shop.example.com"},
			},
			ResponseSignal: &ResponseSignal{Status: 200, Evidence: "payload reflected unencoded in response body"},
		},
		FindingRef: "finding-xss-001",
		Producer:   "artex-instance-a",
		Generator:  "artex",
		Model:      "claude-opus-4-8",
		Severity:   "high",
		Confidence: "confirmed",
	}, true)
	out = append(out, vectorFile{
		Name:         "reflected-xss-query",
		Note:         "Reflected XSS on q; blocks the proof and XSS variants, passes benign input and off-scope requests.",
		PublicKeyB64: pub,
		Rule:         xss,
		Probes: []vectorProbe{
			{Desc: "proof exploit blocks", Request: xss.Source.Exploit.Request, ExpectBlocked: true},
			{Desc: "img-onerror XSS variant blocks", Request: ProofRequest{Method: "GET", URL: "https://shop.example.com/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", Headers: map[string]string{"Host": "shop.example.com"}}, ExpectBlocked: true},
			{Desc: "benign search passes", Request: ProofRequest{Method: "GET", URL: "https://shop.example.com/search?q=blue+running+shoes", Headers: map[string]string{"Host": "shop.example.com"}}, ExpectBlocked: false},
			{Desc: "same payload on a different path passes (scoped)", Request: ProofRequest{Method: "GET", URL: "https://shop.example.com/catalog?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", Headers: map[string]string{"Host": "shop.example.com"}}, ExpectBlocked: false},
			{Desc: "same payload on a different host passes (scoped)", Request: ProofRequest{Method: "GET", URL: "https://other.example.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", Headers: map[string]string{"Host": "other.example.com"}}, ExpectBlocked: false},
			{Desc: "payload on an unscoped parameter passes", Request: ProofRequest{Method: "GET", URL: "https://shop.example.com/search?sort=%3Cscript%3Ealert(1)%3C%2Fscript%3E", Headers: map[string]string{"Host": "shop.example.com"}}, ExpectBlocked: false},
		},
	})

	// 2. SQL injection in a POST body parameter.
	sqli := mk(NewInput{
		Detection: Detection{
			Class:           "sqli",
			MatchLocation:   "body",
			Parameter:       "username",
			Operator:        "detect_sqli",
			Pattern:         "libinjection:sqli",
			Transformations: []string{"url_decode", "lowercase"},
			Scope:           &Scope{Path: "/login", PathMatch: "exact", Method: "POST"},
			Action:          "block",
		},
		Exploit: Exploit{
			Request: ProofRequest{
				Method:  "POST",
				URL:     "https://app.example.com/login",
				Headers: map[string]string{"Host": "app.example.com", "Content-Type": "application/x-www-form-urlencoded"},
				BodyB64: base64.StdEncoding.EncodeToString([]byte("username=admin'--&password=x")),
			},
			ResponseSignal: &ResponseSignal{Status: 200, Evidence: "authentication bypassed; admin session issued"},
		},
		FindingRef: "finding-sqli-002",
		Producer:   "artex-instance-a",
		Generator:  "artex",
		Severity:   "critical",
		Confidence: "confirmed",
	}, true)
	out = append(out, vectorFile{
		Name:         "sqli-body-login",
		Note:         "Auth-bypass SQLi on username; blocks the proof, passes a normal login.",
		PublicKeyB64: pub,
		Rule:         sqli,
		Probes: []vectorProbe{
			{Desc: "proof exploit blocks", Request: sqli.Source.Exploit.Request, ExpectBlocked: true},
			{Desc: "union-select variant blocks", Request: ProofRequest{Method: "POST", URL: "https://app.example.com/login", Headers: map[string]string{"Host": "app.example.com", "Content-Type": "application/x-www-form-urlencoded"}, BodyB64: base64.StdEncoding.EncodeToString([]byte("username=x' UNION SELECT 1,2,3-- -&password=x"))}, ExpectBlocked: true},
			{Desc: "benign login passes", Request: ProofRequest{Method: "POST", URL: "https://app.example.com/login", Headers: map[string]string{"Host": "app.example.com", "Content-Type": "application/x-www-form-urlencoded"}, BodyB64: base64.StdEncoding.EncodeToString([]byte("username=alice&password=correct-horse"))}, ExpectBlocked: false},
		},
	})

	// 3. Regex-based path traversal in a query parameter (explicit pattern, not libinjection).
	trav := mk(NewInput{
		Detection: Detection{
			Class:           "path_traversal",
			MatchLocation:   "query",
			Parameter:       "file",
			Operator:        "regex",
			Pattern:         `(?:\.\./|\.\.\\|%2e%2e[/\\])`,
			Transformations: []string{"url_decode_uni", "normalize_path"},
			Scope:           &Scope{Path: "/download", PathMatch: "prefix"},
			Action:          "block",
		},
		Exploit: Exploit{
			Request: ProofRequest{
				Method:  "GET",
				URL:     "https://files.example.com/download?file=..%2f..%2f..%2fetc%2fpasswd",
				Headers: map[string]string{"Host": "files.example.com"},
			},
			ResponseSignal: &ResponseSignal{Status: 200, Evidence: "root:x:0:0 returned in body"},
		},
		FindingRef: "finding-trav-003",
		Producer:   "artex-instance-b",
		Generator:  "artex",
		Severity:   "high",
		Confidence: "confirmed",
	}, true)
	out = append(out, vectorFile{
		Name:         "path-traversal-query",
		Note:         "Regex traversal rule with a prefix path scope.",
		PublicKeyB64: pub,
		Rule:         trav,
		Probes: []vectorProbe{
			{Desc: "proof exploit blocks", Request: trav.Source.Exploit.Request, ExpectBlocked: true},
			{Desc: "benign filename passes", Request: ProofRequest{Method: "GET", URL: "https://files.example.com/download?file=report-2026.pdf", Headers: map[string]string{"Host": "files.example.com"}}, ExpectBlocked: false},
			{Desc: "traversal off the scoped prefix passes", Request: ProofRequest{Method: "GET", URL: "https://files.example.com/view?file=..%2f..%2f..%2fetc%2fpasswd", Headers: map[string]string{"Host": "files.example.com"}}, ExpectBlocked: false},
		},
	})

	// 4. Operator/transformation semantics (SPEC §2.6): a `contains` rule with a lowercase pattern
	// and [url_decode_uni, lowercase] transforms. Locks three things across implementations: the
	// transforms apply in order (decode, THEN lowercase), matching is case-insensitive only because
	// of the lowercase transform, and `contains` is a substring test (so a benign value containing
	// "script" but not "<script" passes).
	sem := mk(NewInput{
		Detection: Detection{
			Class:           "xss",
			MatchLocation:   "query",
			Parameter:       "name",
			Operator:        "contains",
			Pattern:         "<script",
			Transformations: []string{"url_decode_uni", "lowercase"},
			Scope:           &Scope{Path: "/comment", PathMatch: "prefix"},
			Action:          "block",
		},
		Exploit: Exploit{
			Request: ProofRequest{
				Method:  "GET",
				URL:     "https://blog.example.com/comment?name=%3CSCRIPT%3Ealert(1)%3C%2FSCRIPT%3E",
				Headers: map[string]string{"Host": "blog.example.com"},
			},
			ResponseSignal: &ResponseSignal{Status: 200, Evidence: "uppercase <SCRIPT> reflected unencoded"},
		},
		FindingRef: "finding-sem-004",
		Producer:   "artex-instance-a",
		Generator:  "artex",
		Severity:   "high",
		Confidence: "confirmed",
	}, true)
	out = append(out, vectorFile{
		Name:         "operator-semantics-case-insensitive",
		Note:         "Locks SPEC §2.6: transform order (decode→lowercase), case-insensitive match via lowercase, and contains-substring semantics.",
		PublicKeyB64: pub,
		Rule:         sem,
		Probes: []vectorProbe{
			{Desc: "uppercase proof blocks (case-insensitive via lowercase transform)", Request: sem.Source.Exploit.Request, ExpectBlocked: true},
			{Desc: "already-lowercase payload blocks", Request: ProofRequest{Method: "GET", URL: "https://blog.example.com/comment?name=%3cscript%3ealert(1)%3c%2fscript%3e", Headers: map[string]string{"Host": "blog.example.com"}}, ExpectBlocked: true},
			{Desc: "benign value containing 'script' but not '<script' passes (substring semantics)", Request: ProofRequest{Method: "GET", URL: "https://blog.example.com/comment?name=javascript-guide", Headers: map[string]string{"Host": "blog.example.com"}}, ExpectBlocked: false},
			{Desc: "payload off the scoped path prefix passes", Request: ProofRequest{Method: "GET", URL: "https://blog.example.com/profile?name=%3CSCRIPT%3Ealert(1)%3C%2FSCRIPT%3E", Headers: map[string]string{"Host": "blog.example.com"}}, ExpectBlocked: false},
		},
	})

	return out
}
