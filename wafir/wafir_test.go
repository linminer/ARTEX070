package wafir

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

// sampleInput is a minimal, valid producer input reused across unit tests.
func sampleInput() NewInput {
	return NewInput{
		Detection: Detection{
			Class:         "xss",
			MatchLocation: "query",
			Parameter:     "q",
			Operator:      "detect_xss",
			Pattern:       "libinjection:xss",
			Scope:         &Scope{Host: "shop.example.com", Path: "/search", PathMatch: "exact", Method: "GET"},
			Action:        "block",
		},
		Exploit: Exploit{
			Request: ProofRequest{
				Method:  "GET",
				URL:     "https://shop.example.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
				Headers: map[string]string{"Host": "shop.example.com"},
			},
		},
		Generator: "artex",
		Severity:  "high",
	}
}

func TestNewRuleDerivesFields(t *testing.T) {
	r, err := NewRule(sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	if !reID.MatchString(r.ID) {
		t.Errorf("id %q malformed", r.ID)
	}
	if !strings.HasPrefix(r.Source.Exploit.TrafficHash, "sha256:") {
		t.Errorf("traffic_hash not set: %q", r.Source.Exploit.TrafficHash)
	}
	if r.Lifecycle.Kind != KindVirtualPatch {
		t.Errorf("kind = %q, want virtual_patch", r.Lifecycle.Kind)
	}
	if r.Lifecycle.Status != StatusCandidate {
		t.Errorf("fresh rule status = %q, want candidate", r.Lifecycle.Status)
	}
}

func TestDeriveIDDeterministicAndIdentityScoped(t *testing.T) {
	r1, _ := NewRule(sampleInput())
	r2, _ := NewRule(sampleInput())
	if r1.ID != r2.ID {
		t.Fatalf("same input gave different ids: %q vs %q", r1.ID, r2.ID)
	}

	// Id depends only on detection+source. Changing lifecycle/provenance must NOT change it.
	r3 := *r1
	r3.Lifecycle.Severity = "low"
	r3.Provenance.Generator = "someone-else"
	if got, _ := DeriveID(&r3); got != r1.ID {
		t.Errorf("id changed on non-identity field: %q vs %q", got, r1.ID)
	}

	// Changing the detection pattern MUST change the id.
	r4 := *r1
	d := r4.Detection
	d.Pattern = "different"
	r4.Detection = d
	if got, _ := DeriveID(&r4); got == r1.ID {
		t.Error("id did not change when detection changed")
	}
}

func TestCanonicalJSONIgnoresSignatureValueAndKeyOrder(t *testing.T) {
	r, _ := NewRule(sampleInput())
	priv, keyID := testKey(t)
	if err := Sign(r, priv, keyID); err != nil {
		t.Fatal(err)
	}
	canonSigned, err := CanonicalJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	// Tampering only with the signature value must not change the canonical (signed) bytes.
	r.Provenance.Signature.Value = "AAAA"
	canonTampered, err := CanonicalJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonSigned) != string(canonTampered) {
		t.Error("CanonicalJSON must exclude the signature value")
	}
}

func TestSignVerifyRoundTripAndTamperDetection(t *testing.T) {
	r, _ := NewRule(sampleInput())
	priv, keyID := testKey(t)
	if err := Sign(r, priv, keyID); err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := Verify(r, pub); err != nil {
		t.Fatalf("verify failed on a freshly signed rule: %v", err)
	}

	// Tamper with a signed field: verification must fail.
	tampered := *r
	d := tampered.Detection
	d.Action = "log"
	tampered.Detection = d
	if err := Verify(&tampered, pub); err == nil {
		t.Error("verify accepted a rule whose detection was altered after signing")
	}

	// Unsigned rule: verify must refuse.
	unsigned, _ := NewRule(sampleInput())
	if err := Verify(unsigned, pub); err == nil {
		t.Error("verify accepted an unsigned rule")
	}
}

func TestParseRejectsUnknownFieldsAndBadEnums(t *testing.T) {
	good, _ := NewRule(sampleInput())
	priv, keyID := testKey(t)
	_ = Sign(good, priv, keyID)
	raw, _ := json.Marshal(good)

	// Baseline: the good rule parses.
	if _, err := Parse(raw); err != nil {
		t.Fatalf("Parse rejected a valid rule: %v", err)
	}

	// Unknown top-level field.
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["surprise"] = true
	bad, _ := json.Marshal(m)
	if _, err := Parse(bad); err == nil {
		t.Error("Parse accepted an unknown field")
	}

	// Invalid enum (match_location).
	_ = json.Unmarshal(raw, &m)
	m["detection"].(map[string]any)["match_location"] = "elsewhere"
	bad2, _ := json.Marshal(m)
	if _, err := Parse(bad2); err == nil {
		t.Error("Parse accepted an invalid match_location")
	}

	// Wrong lifecycle kind (must be virtual_patch).
	_ = json.Unmarshal(raw, &m)
	m["lifecycle"].(map[string]any)["kind"] = "permanent_fix"
	bad3, _ := json.Marshal(m)
	if _, err := Parse(bad3); err == nil {
		t.Error("Parse accepted a non-virtual_patch kind")
	}
}

func TestRunValidationBlocksProof(t *testing.T) {
	r, _ := NewRule(sampleInput())
	if err := RunValidation(r); err != nil {
		t.Fatal(err)
	}
	if r.Validation == nil || !r.Validation.TruePositive.Blocked {
		t.Fatal("expected the rule to block its own proof")
	}
	if r.Lifecycle.Status != StatusValidated {
		t.Errorf("status = %q, want validated after a blocking self-test", r.Lifecycle.Status)
	}
	if r.Validation.Engine != EngineName {
		t.Errorf("engine = %q, want %q", r.Validation.Engine, EngineName)
	}
}

func TestToSecLangChainOrder(t *testing.T) {
	r, _ := NewRule(sampleInput())
	sl, err := ToSecLang(r)
	if err != nil {
		t.Fatal(err)
	}
	// The detection condition must be the last link in the chain.
	lines := strings.Split(strings.TrimSpace(sl), "\n")
	last := lines[len(lines)-1]
	if !strings.Contains(last, "ARGS_GET:q") || !strings.Contains(last, "@detectXSS") {
		t.Errorf("detection not the final chain link:\n%s", sl)
	}
	// The starter carries the disruptive action; later links do not.
	if !strings.Contains(lines[0], "deny") {
		t.Errorf("chain starter missing disruptive action:\n%s", sl)
	}
	for _, l := range lines[1:] {
		if strings.Contains(l, "deny") {
			t.Errorf("non-starter link carries a disruptive action:\n%s", sl)
		}
	}
}

func TestToSecLangEscapesMsgID(t *testing.T) {
	r, _ := NewRule(sampleInput())
	// A rule id can be attacker-influenced via the self-signed import path. A
	// single quote must not break out of msg:'…' to inject further actions, and
	// an embedded newline must not split the rule onto a second physical line.
	r.ID = "wafir-x',deny,id:666\nSecRule"
	sl, err := ToSecLang(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sl, "x',") {
		t.Errorf("single quote in rule id broke out of msg into an action:\n%s", sl)
	}
	if !strings.Contains(sl, `x\'`) {
		t.Errorf("single quote in rule id was not escaped:\n%s", sl)
	}
	first := strings.SplitN(strings.TrimSpace(sl), "\n", 2)[0]
	if !strings.Contains(first, "id:666 SecRule'") {
		t.Errorf("newline in rule id was not flattened into the msg on one line:\n%s", sl)
	}
}

func TestRepresentableClasses(t *testing.T) {
	for _, c := range []string{"xss", "sqli", "command_injection", "path_traversal", "lfi", "ssti"} {
		if !Representable(c) {
			t.Errorf("expected %q to be representable", c)
		}
	}
	// Classes whose exploit is an authorized-looking request are not content-matchable (SPEC §2.5).
	for _, c := range []string{"idor", "bola", "broken_access_control", "business_logic", "auth_bypass", ""} {
		if Representable(c) {
			t.Errorf("expected %q to be non-representable", c)
		}
	}
}

func testKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, "unit-test-key"
}
