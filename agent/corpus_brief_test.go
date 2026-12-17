package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// mkFindingNode builds a finding exploration node as FindingsSharingAssets returns
// it: payload JSON + FindingID + SourceTaskID set, Inherited.
func mkFindingNode(findingID, sourceTask int64, vulnclass, severity, summary, status string) *db.Node {
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": vulnclass,
		"severity":  severity,
		"summary":   summary,
		"status":    status,
	})
	return &db.Node{
		ID:           findingID * 10,
		Kind:         db.KindFinding,
		Payload:      payload,
		FindingID:    findingID,
		SourceTaskID: sourceTask,
		Inherited:    true,
	}
}

func idSet(ids ...int64) map[int64]struct{} {
	m := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		m[id] = struct{}{}
	}
	return m
}

func TestCorpusBriefEnabled(t *testing.T) {
	cases := map[string]bool{
		"1": true, "true": true, "on": true, "yes": true, "TRUE": true, " On ": true,
		"": false, "0": false, "false": false, "off": false, "no": false, "nope": false,
	}
	for v, want := range cases {
		t.Setenv(CorpusBriefEnv, v)
		if got := corpusBriefEnabled(); got != want {
			t.Errorf("corpusBriefEnabled(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestOverlapCount(t *testing.T) {
	intent := idSet(1, 2, 3)
	if got := overlapCount([]int64{2, 3, 9}, intent); got != 2 {
		t.Errorf("overlap = %d, want 2", got)
	}
	if got := overlapCount([]int64{7, 8}, intent); got != 0 {
		t.Errorf("overlap = %d, want 0", got)
	}
	if got := overlapCount(nil, intent); got != 0 {
		t.Errorf("overlap(nil) = %d, want 0", got)
	}
}

func TestRankCorpusFindingsOrdering(t *testing.T) {
	intent := idSet(1, 2)
	// a: overlap 1, high     -> ranks below b and c
	// b: overlap 2, low      -> most overlap wins, ranks first
	// c: overlap 1, critical -> beats a on severity (tie overlap)
	// d: overlap 1, high, newer id than a -> beats a on recency (tie overlap+sev)
	nodes := []*db.Node{
		mkFindingNode(100, 11, "idor", "high", "a: IDOR on /x", "confirmed"),
		mkFindingNode(101, 12, "sqli", "low", "b: SQLi on /y", "confirmed"),
		mkFindingNode(102, 13, "rce", "critical", "c: RCE on /z", "confirmed"),
		mkFindingNode(103, 14, "ssrf", "high", "d: SSRF on /w", "confirmed"),
	}
	meta := map[int64]db.FindingDedupMeta{
		100: {AssetIDs: []int64{1}, Status: "confirmed"},
		101: {AssetIDs: []int64{1, 2}, Status: "confirmed"},
		102: {AssetIDs: []int64{2}, Status: "confirmed"},
		103: {AssetIDs: []int64{1}, Status: "confirmed"},
	}
	got := rankCorpusFindings(nodes, meta, intent)
	if len(got) != 4 {
		t.Fatalf("got %d items, want 4", len(got))
	}
	wantOrder := []int64{101, 102, 103, 100} // b (overlap2), c (crit), d (newer), a
	for i, want := range wantOrder {
		if got[i].FindingID != want {
			t.Errorf("rank[%d] = finding %d, want %d (order: %v)", i, got[i].FindingID, want, briefIDs(got))
		}
	}
}

func TestRankCorpusFindingsFiltersAndCaps(t *testing.T) {
	intent := idSet(1)
	var nodes []*db.Node
	meta := map[int64]db.FindingDedupMeta{}
	// 10 live confirmed findings, all overlap 1, same severity -> recency orders them.
	for i := int64(1); i <= 10; i++ {
		fid := 200 + i
		nodes = append(nodes, mkFindingNode(fid, 20, "idor", "medium", "live finding", "confirmed"))
		meta[fid] = db.FindingDedupMeta{AssetIDs: []int64{1}, Status: "confirmed"}
	}
	// dismissed: must be dropped even though retrieved.
	nodes = append(nodes, mkFindingNode(900, 20, "idor", "critical", "dismissed dup", "duplicate"))
	meta[900] = db.FindingDedupMeta{AssetIDs: []int64{1}, Status: "duplicate"}
	nodes = append(nodes, mkFindingNode(901, 20, "idor", "critical", "false positive", "false_positive"))
	meta[901] = db.FindingDedupMeta{AssetIDs: []int64{1}, Status: "false_positive"}
	// empty summary: nothing to show -> dropped.
	nodes = append(nodes, mkFindingNode(902, 20, "idor", "high", "", "confirmed"))
	meta[902] = db.FindingDedupMeta{AssetIDs: []int64{1}, Status: "confirmed"}
	// duplicate finding id in the node list -> deduped.
	nodes = append(nodes, mkFindingNode(210, 20, "idor", "medium", "live finding", "confirmed"))

	got := rankCorpusFindings(nodes, meta, intent)
	if len(got) != corpusBriefCap {
		t.Fatalf("got %d items, want cap %d", len(got), corpusBriefCap)
	}
	for _, it := range got {
		if isDismissedFindingStatus(it.Status) {
			t.Errorf("dismissed finding %d leaked into brief", it.FindingID)
		}
		if it.FindingID == 900 || it.FindingID == 901 || it.FindingID == 902 {
			t.Errorf("filtered finding %d leaked into brief", it.FindingID)
		}
	}
	// highest finding ids survive the cap (recency within equal overlap+severity).
	if got[0].FindingID != 210 {
		t.Errorf("rank[0] = %d, want 210 (newest)", got[0].FindingID)
	}
}

func TestRankCorpusFindingsEmpty(t *testing.T) {
	if got := rankCorpusFindings(nil, nil, idSet(1)); got != nil {
		t.Errorf("empty input = %v, want nil", got)
	}
	// All dismissed -> nil, not an empty slice (callers render nothing on nil).
	nodes := []*db.Node{mkFindingNode(1, 1, "idor", "high", "dup", "duplicate")}
	meta := map[int64]db.FindingDedupMeta{1: {Status: "duplicate"}}
	if got := rankCorpusFindings(nodes, meta, idSet(1)); got != nil {
		t.Errorf("all-dismissed = %v, want nil", got)
	}
}

func TestRankCorpusFindingsStatusFallbackToPayload(t *testing.T) {
	// meta has no row for this finding; status falls back to payload and is honored.
	nodes := []*db.Node{mkFindingNode(5, 1, "idor", "high", "payload-status dup", "duplicate")}
	if got := rankCorpusFindings(nodes, map[int64]db.FindingDedupMeta{}, idSet(1)); got != nil {
		t.Errorf("payload-dismissed = %v, want nil", got)
	}
}

func TestRenderWorkerCorpusBriefEmpty(t *testing.T) {
	env := newDataEnvelope()
	if got := renderWorkerCorpusBrief(nil, env); got != "" {
		t.Errorf("render(nil) = %q, want empty", got)
	}
	if got := renderWorkerCorpusBrief([]corpusBriefItem{}, env); got != "" {
		t.Errorf("render([]) = %q, want empty", got)
	}
}

func TestRenderWorkerCorpusBriefFraming(t *testing.T) {
	env := newDataEnvelope()
	items := []corpusBriefItem{
		{FindingID: 42, SourceTask: 7, Class: "sqli", Severity: "high", Status: "confirmed", Summary: "SQLi on /api/login"},
	}
	out := renderWorkerCorpusBrief(items, env)
	if out == "" {
		t.Fatal("render returned empty for non-empty items")
	}
	// Data-enveloped under the right field, carrying this envelope's nonce.
	if !strings.Contains(out, "field=related_prior_findings") {
		t.Errorf("missing envelope field marker:\n%s", out)
	}
	if !strings.Contains(out, env.nonce) {
		t.Error("rendered block does not carry the envelope nonce")
	}
	// Header frames them as leads to verify, not confirmed facts here.
	if !strings.Contains(out, "leads to verify") {
		t.Errorf("header missing the verify framing:\n%s", out)
	}
	// Payload survives into the block.
	for _, want := range []string{"\"finding_id\":42", "\"source_task\":7", "SQLi on /api/login"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered block missing %q", want)
		}
	}
}

func briefIDs(items []corpusBriefItem) []int64 {
	out := make([]int64, len(items))
	for i, it := range items {
		out[i] = it.FindingID
	}
	return out
}
