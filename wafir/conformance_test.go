package wafir

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestConformanceVectors is the heart of the reference suite: every vector in
// testdata/vectors must (1) parse and validate as a well-formed WAFIR 0.1 document,
// (2) carry a signature that verifies under its embedded public key, (3) re-derive the
// exact id it was stored with, and (4) produce, for every probe, the engine decision the
// vector records. Another implementation is conforming iff its engine returns the same
// blocked results for these probes.
func TestConformanceVectors(t *testing.T) {
	dir := filepath.Join("testdata", "vectors")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read vectors dir: %v", err)
	}
	var seen int
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		seen++
		name := e.Name()
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			var v vectorFile
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatalf("unmarshal vector: %v", err)
			}

			// (1) The embedded rule, re-marshaled, must pass strict Parse (unknown-field
			// rejection + structural validation).
			ruleJSON, err := json.Marshal(v.Rule)
			if err != nil {
				t.Fatalf("marshal rule: %v", err)
			}
			parsed, err := Parse(ruleJSON)
			if err != nil {
				t.Fatalf("Parse rejected a conformance rule: %v", err)
			}

			// (2) Signature verifies under the vector's public key.
			pubRaw, err := base64.StdEncoding.DecodeString(v.PublicKeyB64)
			if err != nil {
				t.Fatalf("decode public key: %v", err)
			}
			if err := Verify(parsed, ed25519.PublicKey(pubRaw)); err != nil {
				t.Errorf("signature did not verify: %v", err)
			}

			// (3) Stable id re-derivation.
			gotID, err := DeriveID(parsed)
			if err != nil {
				t.Fatalf("DeriveID: %v", err)
			}
			if gotID != parsed.ID {
				t.Errorf("id mismatch: stored %q, derived %q", parsed.ID, gotID)
			}

			// (4) Engine decisions.
			for i, p := range v.Probes {
				dec, err := Evaluate(parsed, &p.Request)
				if err != nil {
					t.Fatalf("probe %d (%s): evaluate: %v", i, p.Desc, err)
				}
				if dec.Blocked != p.ExpectBlocked {
					t.Errorf("probe %d (%s): blocked=%v, want %v", i, p.Desc, dec.Blocked, p.ExpectBlocked)
				}
			}
		})
	}
	if seen == 0 {
		t.Fatal("no conformance vectors found; run WAFIR_GEN=1 go test -run TestGenerateVectors")
	}
}
