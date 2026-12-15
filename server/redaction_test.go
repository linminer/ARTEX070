package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// These tests exercise the redaction helpers directly on a bare Server (no DB):
// the helpers only need the process Redactor, which builds itself lazily.

func TestRedactFindingMasksTextAndKeepsTaxonomy(t *testing.T) {
	s := &Server{}
	orig := &db.DBFinding{
		VulnClass:           "SQL Injection",
		Severity:            "critical",
		Status:              "confirmed",
		Name:                "SQLi on api.example.com",
		Summary:             "Injection at https://api.example.com/login reachable from 10.0.0.5.",
		Evidence:            "payload hit admin@example.org mailbox",
		Report:              "## Remediation\nPatch api.example.com and block 10.0.0.5.",
		TaskDescription:     "Engagement against example.com",
		Counterevidence:     "WAF on waf.example.com did not block",
		ConfidenceRationale: "confirmed on db.example.com",
		VerificationNote:    "retested via 203.0.113.7",
		TrafficBindings:     []db.FindingTrafficBinding{{}},
		TrafficCount:        3,
	}
	got := s.redactFinding(orig)

	// Identifiers must be gone from every free-text field.
	for name, val := range map[string]string{
		"Name": got.Name, "Summary": got.Summary, "Evidence": got.Evidence,
		"Report": got.Report, "TaskDescription": got.TaskDescription,
		"Counterevidence": got.Counterevidence, "ConfidenceRationale": got.ConfidenceRationale,
		"VerificationNote": got.VerificationNote,
	} {
		for _, leak := range []string{"example.com", "example.org", "10.0.0.5", "203.0.113.7", "admin@"} {
			if strings.Contains(val, leak) {
				t.Errorf("%s leaked %q: %q", name, leak, val)
			}
		}
	}
	// Taxonomy / triage fields are preserved.
	if got.VulnClass != "SQL Injection" || got.Severity != "critical" || got.Status != "confirmed" {
		t.Errorf("taxonomy fields changed: %+v", got)
	}
	// The remediation heading structure survives (only the host inside it is masked).
	if !strings.Contains(got.Report, "## Remediation") {
		t.Errorf("remediation heading lost: %q", got.Report)
	}
	// Traffic evidence bindings are dropped; the count stays truthful.
	if got.TrafficBindings != nil {
		t.Errorf("traffic bindings not cleared")
	}
	if got.TrafficCount != 3 {
		t.Errorf("traffic count changed: %d", got.TrafficCount)
	}
	// The original row must be untouched (view transform, never a mutation).
	if orig.Summary != "Injection at https://api.example.com/login reachable from 10.0.0.5." ||
		orig.TrafficBindings == nil {
		t.Errorf("original finding was mutated: %+v", orig)
	}
}

func TestRedactAssetMasksNetworkFields(t *testing.T) {
	s := &Server{}
	orig := &db.Asset{
		Type:         "service",
		URL:          "https://shop.example.com/cart",
		Domain:       "shop.example.com",
		RootDomain:   "example.com",
		IP:           "198.51.100.9",
		AppName:      "Acme Store",
		BoundDomains: []string{"www.example.com", "cdn.example.com"},
	}
	got := s.redactAsset(orig)
	for _, leak := range []string{"example.com", "198.51.100.9"} {
		if strings.Contains(got.URL, leak) || strings.Contains(got.Domain, leak) ||
			strings.Contains(got.RootDomain, leak) || strings.Contains(got.IP, leak) {
			t.Errorf("asset leaked %q: %+v", leak, got)
		}
		for _, bd := range got.BoundDomains {
			if strings.Contains(bd, leak) {
				t.Errorf("bound domain leaked %q: %q", leak, bd)
			}
		}
	}
	// App name is not a network identifier; it is left alone.
	if got.AppName != "Acme Store" {
		t.Errorf("app name changed: %q", got.AppName)
	}
	if orig.Domain != "shop.example.com" {
		t.Errorf("original asset mutated: %+v", orig)
	}
}

func TestRedactionConsistentAcrossFindingAndAsset(t *testing.T) {
	// The same host appearing in a finding's summary and as an asset's domain must
	// mask to the same pseudonym, so a reader can still tell they are the same host.
	s := &Server{}
	f := s.redactFinding(&db.DBFinding{Summary: "seen at api.example.com"})
	a := s.redactAsset(&db.Asset{Domain: "api.example.com"})
	if !strings.Contains(f.Summary, a.Domain) {
		t.Fatalf("host masked differently in finding (%q) and asset (%q)", f.Summary, a.Domain)
	}
}

func TestRedactFindingDTOMasksAssetsAndDropsBindings(t *testing.T) {
	s := &Server{}
	d := &FindingDTO{
		VulnClass:       "XSS",
		Severity:        "high",
		Name:            "XSS on app.example.com",
		Summary:         "reflected at https://app.example.com/q",
		TaskDescription: "target example.com",
		Assets: []FindingAssetDTO{
			{ID: "1", Type: "service", Label: "GET https://app.example.com/q"},
			{ID: "2", Type: "ip", Label: "10.0.0.5:443"},
		},
		TrafficBindings: []db.FindingTrafficBinding{{}},
	}
	s.redactFindingDTO(d)
	if strings.Contains(d.Name, "example.com") || strings.Contains(d.Summary, "example.com") ||
		strings.Contains(d.TaskDescription, "example.com") {
		t.Errorf("DTO text leaked host: %+v", d)
	}
	for _, a := range d.Assets {
		if strings.Contains(a.Label, "example.com") || strings.Contains(a.Label, "10.0.0.5") {
			t.Errorf("asset label leaked: %q", a.Label)
		}
	}
	if d.VulnClass != "XSS" || d.Severity != "high" {
		t.Errorf("DTO taxonomy changed")
	}
	if d.TrafficBindings != nil {
		t.Errorf("DTO traffic bindings not cleared")
	}
}

func TestRedactWorklistAndGroupsAndTree(t *testing.T) {
	s := &Server{}

	items := []*db.RemediationItem{{
		VulnClass:   "RCE",
		Severity:    "critical",
		Name:        "RCE on host.example.com",
		Remediation: "Patch host.example.com; rotate keys on 10.0.0.5.",
	}}
	ri := s.redactWorklist(items)
	if strings.Contains(ri[0].Name, "example.com") || strings.Contains(ri[0].Remediation, "example.com") ||
		strings.Contains(ri[0].Remediation, "10.0.0.5") {
		t.Errorf("worklist leaked: %+v", ri[0])
	}
	if ri[0].VulnClass != "RCE" || ri[0].Severity != "critical" {
		t.Errorf("worklist taxonomy changed")
	}
	if items[0].Name != "RCE on host.example.com" {
		t.Errorf("worklist original mutated")
	}

	groups := []db.FindingGroup{{TaskName: "scan of example.com", TaskDescription: "hit api.example.com"}}
	s.redactFindingGroups(groups)
	if strings.Contains(groups[0].TaskName, "example.com") || strings.Contains(groups[0].TaskDescription, "example.com") {
		t.Errorf("group leaked: %+v", groups[0])
	}

	tree := &db.FindingAssetTree{Nodes: []db.FindingAssetNode{
		{Key: "a:1", Kind: "subdomain", Label: "api.example.com"},
		{Key: "a:2", Kind: "company", Label: "Acme Corp"},
	}}
	s.redactAssetTree(tree)
	if strings.Contains(tree.Nodes[0].Label, "example.com") {
		t.Errorf("tree node leaked: %q", tree.Nodes[0].Label)
	}
	// Opaque keys and the company label (not a network identifier) are preserved.
	if tree.Nodes[0].Key != "a:1" || tree.Nodes[1].Label != "Acme Corp" {
		t.Errorf("tree structure/company label altered: %+v", tree.Nodes)
	}
}

// A retest's agent session text — its summary, evidence, operator notes and any
// error line — can name the target, exactly like a finding's own fields. In
// redacted mode those rows must be masked too; before this, the per-finding
// retest panel served them raw while the finding's Digest was redacted.
func TestRedactRetestMasksSessionText(t *testing.T) {
	s := &Server{}
	finished := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	orig := &db.FindingRetest{
		ID:         7,
		FindingID:  42,
		Status:     "completed",
		Verdict:    "reproduced",
		Kind:       "agentic",
		Notes:      "re-check api.example.com after the patch",
		Summary:    "Still reproducible at https://api.example.com/login from 10.0.0.5.",
		Evidence:   "payload reached admin@example.org via waf.example.com",
		Error:      "dial tcp 203.0.113.7:443: timeout",
		FinishedAt: &finished,
	}
	got := s.redactRetest(orig)

	for name, val := range map[string]string{
		"Summary": got.Summary, "Evidence": got.Evidence, "Notes": got.Notes, "Error": got.Error,
	} {
		for _, leak := range []string{"example.com", "example.org", "10.0.0.5", "203.0.113.7", "admin@"} {
			if strings.Contains(val, leak) {
				t.Errorf("%s leaked %q: %q", name, leak, val)
			}
		}
	}
	// Taxonomy / disposition fields are untouched.
	if got.Verdict != "reproduced" || got.Status != "completed" || got.Kind != "agentic" {
		t.Errorf("disposition changed: %+v", got)
	}
	// View transform, never a mutation: the original row is untouched.
	if orig.Summary != "Still reproducible at https://api.example.com/login from 10.0.0.5." {
		t.Errorf("original summary mutated: %q", orig.Summary)
	}
}

// The global Retesting list and the paste-and-retest preview both carry the
// finding's Name, which can name the target; both are masked in redacted mode.
func TestRedactRetestListAndResolveMaskFindingName(t *testing.T) {
	s := &Server{}

	list := []retestListDTO{
		{RetestListItem: db.RetestListItem{FindingID: 1, FindingName: "SQLi on api.example.com", VulnClass: "SQL Injection", Severity: "high"}, RefCode: "ARTEX-F-000001"},
	}
	s.redactRetestList(list)
	if strings.Contains(list[0].FindingName, "example.com") {
		t.Errorf("list row leaked finding name: %q", list[0].FindingName)
	}
	// Taxonomy and the opaque ref code are preserved.
	if list[0].VulnClass != "SQL Injection" || list[0].RefCode != "ARTEX-F-000001" {
		t.Errorf("list taxonomy/ref altered: %+v", list[0])
	}

	items := []db.RetestResolveItem{
		{ID: 1, RefCode: "ARTEX-F-000001", Name: "RCE on build.example.com", VulnClass: "RCE"},
	}
	s.redactResolveItems(items)
	if strings.Contains(items[0].Name, "example.com") {
		t.Errorf("resolve item leaked finding name: %q", items[0].Name)
	}
	if items[0].VulnClass != "RCE" || items[0].RefCode != "ARTEX-F-000001" {
		t.Errorf("resolve taxonomy/ref altered: %+v", items[0])
	}
}

// A tracked batch's rows carry the finding's name, which can name the target, so
// redacted mode masks it like the other retest surfaces. Ref code, verdict,
// status and progress are opaque or derived and must survive.
func TestRedactRetestBatchesMasksMemberNames(t *testing.T) {
	s := &Server{}
	out := []retestBatchDTO{
		{
			RetestBatch: db.RetestBatch{ID: 1, Total: 1, Done: 1},
			Members: []retestBatchMemberDTO{
				{
					RetestBatchMember: db.RetestBatchMember{
						FindingID: 1, FindingName: "RCE on build.example.com",
						Verdict: "reproduced", Status: "completed", Done: true,
					},
					RefCode: "ARTEX-F-000001",
				},
			},
		},
	}
	s.redactRetestBatches(out)
	if strings.Contains(out[0].Members[0].FindingName, "example.com") {
		t.Errorf("batch member leaked finding name: %q", out[0].Members[0].FindingName)
	}
	if m := out[0].Members[0]; m.RefCode != "ARTEX-F-000001" || m.Verdict != "reproduced" || m.Status != "completed" || !m.Done {
		t.Errorf("batch member non-name fields altered: %+v", m)
	}
}
