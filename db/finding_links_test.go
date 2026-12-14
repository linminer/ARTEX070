package db

import (
	"strconv"
	"testing"
)

// --- pure unit tests (no database; run everywhere, like finding_categories_test.go) ---

func TestValidFindingLinkKind(t *testing.T) {
	for _, s := range []string{FindingLinkEnables, FindingLinkPivotsTo, FindingLinkEscalates} {
		if !ValidFindingLinkKind(s) {
			t.Errorf("%q should be a valid kind", s)
		}
	}
	for _, s := range []string{"", "enable", "ENABLES", "pivot", "yields", "enables "} {
		if ValidFindingLinkKind(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func TestValidFindingLinkSource(t *testing.T) {
	for _, s := range []string{FindingLinkSourceAgent, FindingLinkSourceInferred, FindingLinkSourceOperator} {
		if !ValidFindingLinkSource(s) {
			t.Errorf("%q should be a valid source", s)
		}
	}
	for _, s := range []string{"", "human", "AGENT", "auto", "operator "} {
		if ValidFindingLinkSource(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func TestParseFindingRef(t *testing.T) {
	cases := []struct {
		in     string
		wantID int64
		wantOK bool
	}{
		{"123", 123, true},
		{"  123  ", 123, true},
		{"ARTEX-F-000123", 123, true},
		{"artex-f-000123", 123, true},
		{"ARTEX-F-123", 123, true}, // any padding
		{"ARTEX-F-1", 1, true},
		{"", 0, false},
		{"0", 0, false},
		{"-4", 0, false},
		{"ARTEX-F-", 0, false},
		{"ARTEX-F-abc", 0, false},
		{"abc", 0, false},
		{"12x", 0, false},
	}
	for _, c := range cases {
		id, ok := parseFindingRef(c.in)
		if id != c.wantID || ok != c.wantOK {
			t.Errorf("parseFindingRef(%q) = (%d, %v), want (%d, %v)", c.in, id, ok, c.wantID, c.wantOK)
		}
	}
}

// --- DB-backed store tests (skip when Postgres is unavailable, e.g. locally) ---

// seedFinding creates a task + a finding node + a findings row and returns the
// findings-table id, for attack-path link tests.
func seedFinding(t *testing.T, d *DB, name string) int64 {
	t.Helper()
	tk, err := d.CreateTask("finding link test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": name, "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "RCE", name, "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return fid
}

func TestAddFindingLinkAndTouching(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	a := seedFinding(t, d, "misconfig")
	b := seedFinding(t, d, "rce")
	c := seedFinding(t, d, "pivot")

	// a enables b, b pivots_to c — a two-hop chain.
	l1, err := d.AddFindingLink(a, &b, nil, FindingLinkEnables, FindingLinkSourceAgent, nil)
	if err != nil {
		t.Fatalf("add a->b: %v", err)
	}
	if l1 <= 0 {
		t.Fatalf("expected a link id, got %d", l1)
	}
	if _, err := d.AddFindingLink(b, &c, nil, FindingLinkPivotsTo, FindingLinkSourceAgent, nil); err != nil {
		t.Fatalf("add b->c: %v", err)
	}

	// Idempotent on (from, to, kind): same triple returns the same id, no dup.
	l1again, err := d.AddFindingLink(a, &b, nil, FindingLinkEnables, FindingLinkSourceOperator, nil)
	if err != nil {
		t.Fatalf("re-add a->b: %v", err)
	}
	if l1again != l1 {
		t.Fatalf("idempotent add returned %d, want existing %d", l1again, l1)
	}

	// b sits in the middle: links touching b must be both edges (a->b and b->c).
	bLinks, err := d.FindingLinksTouching(b)
	if err != nil {
		t.Fatalf("touching b: %v", err)
	}
	if len(bLinks) != 2 {
		t.Fatalf("links touching b = %d, want 2", len(bLinks))
	}

	// The re-add kept the first assertion's source (agent), not operator.
	aLinks, err := d.FindingLinksTouching(a)
	if err != nil {
		t.Fatalf("touching a: %v", err)
	}
	if len(aLinks) != 1 {
		t.Fatalf("links touching a = %d, want 1", len(aLinks))
	}
	if aLinks[0].Source != FindingLinkSourceAgent {
		t.Errorf("source after idempotent re-add = %q, want %q (first assertion wins)", aLinks[0].Source, FindingLinkSourceAgent)
	}
	if aLinks[0].ToFindingID == nil || *aLinks[0].ToFindingID != b {
		t.Errorf("a's link target = %v, want finding %d", aLinks[0].ToFindingID, b)
	}
	if aLinks[0].ToAssetID != nil {
		t.Errorf("finding→finding link should have nil asset target, got %v", aLinks[0].ToAssetID)
	}

	// A different kind between the same pair is a distinct edge.
	if _, err := d.AddFindingLink(a, &b, nil, FindingLinkEscalates, FindingLinkSourceAgent, nil); err != nil {
		t.Fatalf("add a->b escalates: %v", err)
	}
	aLinks, _ = d.FindingLinksTouching(a)
	if len(aLinks) != 2 {
		t.Fatalf("links touching a after second kind = %d, want 2", len(aLinks))
	}
}

func TestAddFindingLinkToAsset(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	a := seedFinding(t, d, "creds")
	assetID, err := d.Assets().UpsertIP(UpsertIPReq{IP: "203.0.113.7"})
	if err != nil {
		t.Fatalf("upsert asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })

	conf := 0.8
	lid, err := d.AddFindingLink(a, nil, &assetID, FindingLinkPivotsTo, FindingLinkSourceInferred, &conf)
	if err != nil {
		t.Fatalf("add finding→asset: %v", err)
	}
	if lid <= 0 {
		t.Fatalf("expected link id, got %d", lid)
	}
	links, err := d.FindingLinksTouching(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 {
		t.Fatalf("links touching a = %d, want 1", len(links))
	}
	l := links[0]
	if l.ToAssetID == nil || *l.ToAssetID != assetID {
		t.Errorf("asset target = %v, want %d", l.ToAssetID, assetID)
	}
	if l.ToFindingID != nil {
		t.Errorf("finding→asset link should have nil finding target, got %v", l.ToFindingID)
	}
	if l.Confidence == nil || *l.Confidence != conf {
		t.Errorf("confidence = %v, want %v", l.Confidence, conf)
	}
}

func TestAddFindingLinkRejectsBadInput(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	a := seedFinding(t, d, "self")
	b := seedFinding(t, d, "other")

	// self-link
	if _, err := d.AddFindingLink(a, &a, nil, FindingLinkEnables, FindingLinkSourceAgent, nil); err == nil {
		t.Error("expected error for self-link")
	}
	// no target
	if _, err := d.AddFindingLink(a, nil, nil, FindingLinkEnables, FindingLinkSourceAgent, nil); err == nil {
		t.Error("expected error for missing target")
	}
	// two targets
	bad := int64(999999)
	if _, err := d.AddFindingLink(a, &b, &bad, FindingLinkEnables, FindingLinkSourceAgent, nil); err == nil {
		t.Error("expected error for two targets")
	}
	// bad kind / source
	if _, err := d.AddFindingLink(a, &b, nil, "yields", FindingLinkSourceAgent, nil); err == nil {
		t.Error("expected error for invalid kind")
	}
	if _, err := d.AddFindingLink(a, &b, nil, FindingLinkEnables, "human", nil); err == nil {
		t.Error("expected error for invalid source")
	}
}

func TestFindingIDByRef(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	a := seedFinding(t, d, "resolve")

	// ref_code form and bare-id form both resolve to the finding id.
	for _, in := range []string{FindingRefCode(a), strconv.FormatInt(a, 10)} {
		got, err := d.FindingIDByRef(in)
		if err != nil {
			t.Fatalf("FindingIDByRef(%q): %v", in, err)
		}
		if got != a {
			t.Errorf("FindingIDByRef(%q) = %d, want %d", in, got, a)
		}
	}
	// unknown / unparseable → (0, nil)
	for _, in := range []string{"ARTEX-F-99999999", "nope", ""} {
		got, err := d.FindingIDByRef(in)
		if err != nil {
			t.Fatalf("FindingIDByRef(%q): %v", in, err)
		}
		if got != 0 {
			t.Errorf("FindingIDByRef(%q) = %d, want 0", in, got)
		}
	}
}
