package db

import (
	"encoding/json"
	"testing"
)

// wafirRuleDB opens the test database (skips without ARTEX_PG_DSN), seeds one finding,
// and cleans both up. Mirrors retestDB.
func wafirRuleDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "sql-injection", "SQLi in id param", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFinding(fid)
		d.Close()
	})
	return d, fid
}

func TestWAFIRRuleUpsertReadRetire(t *testing.T) {
	d, fid := wafirRuleDB(t)

	doc := json.RawMessage(`{"format_version":"0.1","id":"wafir-abc123def456","detection":{"class":"sqli"}}`)
	r := WAFIRRule{
		ID:          "wafir-abc123def456",
		FindingID:   fid,
		Class:       "sqli",
		Status:      WAFIRStatusValidated,
		Validated:   true,
		TrafficHash: "sha256:" + stringOfLen(64, 'a'),
		Model:       "test-model",
		Document:    doc,
	}
	if err := d.UpsertWAFIRRule(r); err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	// Idempotent on the rule id.
	if err := d.UpsertWAFIRRule(r); err != nil {
		t.Fatalf("idempotent upsert: %v", err)
	}
	got, err := d.WAFIRRulesForFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 live rule after idempotent upsert, got %d", len(got))
	}
	if got[0].ID != r.ID || !got[0].Validated || got[0].Class != "sqli" {
		t.Errorf("round-trip mismatch: %+v", got[0])
	}
	if !json.Valid(got[0].Document) {
		t.Errorf("stored document is not valid JSON: %s", got[0].Document)
	}

	// A re-synthesis with a different detection (new id) replaces the live rule.
	r2 := r
	r2.ID = "wafir-999888777666"
	r2.Status = WAFIRStatusCandidate
	r2.Validated = false
	if err := d.UpsertWAFIRRule(r2); err != nil {
		t.Fatalf("replace upsert: %v", err)
	}
	got, err = d.WAFIRRulesForFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 live rule after replacement, got %d", len(got))
	}
	if got[0].ID != r2.ID {
		t.Errorf("expected live rule %q after replacement, got %q (old rule not superseded)", r2.ID, got[0].ID)
	}

	// Retirement removes it from the live set.
	n, err := d.RetireWAFIRRulesForFinding(fid, "ARTEX-F-000123")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("expected to retire 1 rule, retired %d", n)
	}
	got, err = d.WAFIRRulesForFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected 0 live rules after retirement, got %d", len(got))
	}
}

func stringOfLen(n int, c byte) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}
