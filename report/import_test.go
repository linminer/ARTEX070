package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A fixture that exercises the tricky cases: two findings, variable-length
// fences (one evidence block contains a ``` run so its fence must widen to
// ````), a detailed report whose body carries its own ##/### headings and a
// horizontal rule, confidence/counterevidence sections, status/verification
// that must normalize, and a second finding with no **Reference** bullet
// (older-export drift).
const fixture = "# Vulnerability Findings Summary Report\n\n" +
	"- **Generated at**: 2026-12-14 17:50:13\n" +
	"- **Total findings**: 2\n\n" +
	"## Summary\n\n" +
	"| Severity | Count |\n| --- | --- |\n| Critical | 1 |\n| High | 1 |\n\n" +
	"## Vulnerability Details\n\n" +
	"### 1. [CRITICAL] SQL injection in login\n\n" +
	"- **Reference**: ARTEX-F-000355\n" +
	"- **Class**: sql injection\n" +
	"- **Status**: confirmed\n" +
	"- **Report stage**: submitted\n" +
	"- **Task**: Go find issues\n" +
	"- **Found at**: 2026-12-11 01:09:59\n" +
	"- **Finding record**: #355\n" +
	"- **PoE level**: 3\n" +
	"- **Verification**: Verified\n" +
	"- **Proof**: no bound traffic evidence\n" +
	"- **Verification note**: retest #929: reproduced\n\n" +
	"The login form concatenates input into SQL.\n\n" +
	"**Evidence:**\n\n" +
	"````\n" +
	"POST /login\n" +
	"body contains a fenced snippet:\n" +
	"```\n" +
	"' OR 1=1 --\n" +
	"```\n" +
	"end of evidence\n" +
	"````\n\n" +
	"**Confidence rationale**:\n\nThe DB returned every row.\n\n" +
	"**Counterevidence**:\n\nWAF blocked one payload shape.\n\n" +
	"**Detailed report:**\n\n" +
	"## Overview\n\nFull writeup.\n\n" +
	"### Reproduction\n\n1. do a thing\n\n---\n\nmore text\n\n" +
	"### 2. [HIGH] broken access control\n\n" +
	"- **Class**: broken access control\n" +
	"- **Status**: bogus-status\n" +
	"- **PoE level**: 9\n" +
	"- **Verification**: unknown (quality lookup failed — proof strength unavailable)\n\n" +
	"No tenant check on the report endpoint.\n\n" +
	"**Evidence:**\n\n```\nGET /report?id=2\n```\n"

func TestParseFindingsSummaryFixture(t *testing.T) {
	imp, err := ParseFindingsSummary(fixture)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if imp.Total != 2 {
		t.Errorf("declared total = %d, want 2", imp.Total)
	}
	if len(imp.Findings) != 2 {
		t.Fatalf("parsed %d findings, want 2; warnings=%v", len(imp.Findings), imp.Warnings)
	}
	if len(imp.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", imp.Warnings)
	}
	if imp.GeneratedAt.IsZero() {
		t.Error("GeneratedAt not parsed")
	}

	f := imp.Findings[0]
	if f.SourceRef != "ARTEX-F-000355" {
		t.Errorf("SourceRef = %q", f.SourceRef)
	}
	if f.Severity != "critical" {
		t.Errorf("Severity = %q", f.Severity)
	}
	if f.Name != "SQL injection in login" {
		t.Errorf("Name = %q", f.Name)
	}
	if f.VulnClass != "sql injection" {
		t.Errorf("VulnClass = %q", f.VulnClass)
	}
	if f.Status != db.FindingConfirmed {
		t.Errorf("Status = %q, want confirmed", f.Status)
	}
	if f.ReportState != "submitted" {
		t.Errorf("ReportState = %q", f.ReportState)
	}
	if f.PoELevel != 3 {
		t.Errorf("PoELevel = %d", f.PoELevel)
	}
	if f.VerificationStatus != db.VerificationVerified {
		t.Errorf("VerificationStatus = %q", f.VerificationStatus)
	}
	if !strings.Contains(f.VerificationNote, "retest #929") {
		t.Errorf("VerificationNote = %q", f.VerificationNote)
	}
	if f.SourceTask != "Go find issues" {
		t.Errorf("SourceTask = %q", f.SourceTask)
	}
	if f.FoundAt.IsZero() {
		t.Error("FoundAt not parsed")
	}
	if f.Summary != "The login form concatenates input into SQL." {
		t.Errorf("Summary = %q", f.Summary)
	}
	// The evidence must include the nested ``` fence intact (widened outer fence).
	if !strings.Contains(f.Evidence, "' OR 1=1 --") || !strings.Contains(f.Evidence, "```") {
		t.Errorf("Evidence lost nested fence: %q", f.Evidence)
	}
	if strings.Contains(f.Evidence, "end of evidence") == false {
		t.Errorf("Evidence truncated: %q", f.Evidence)
	}
	if f.ConfidenceRationale != "The DB returned every row." {
		t.Errorf("ConfidenceRationale = %q", f.ConfidenceRationale)
	}
	if f.Counterevidence != "WAF blocked one payload shape." {
		t.Errorf("Counterevidence = %q", f.Counterevidence)
	}
	// The detailed report keeps its own headings and the inner --- rule, and must
	// not bleed into finding #2.
	if !strings.Contains(f.Report, "## Overview") || !strings.Contains(f.Report, "### Reproduction") {
		t.Errorf("Report lost headings: %q", f.Report)
	}
	if !strings.Contains(f.Report, "more text") {
		t.Errorf("Report dropped content after inner ---: %q", f.Report)
	}
	if strings.Contains(f.Report, "broken access control") {
		t.Errorf("Report bled into finding #2: %q", f.Report)
	}

	// Finding #2: no reference, invalid status/verification/poe normalized.
	g := imp.Findings[1]
	if g.SourceRef != "" {
		t.Errorf("finding 2 SourceRef = %q, want empty", g.SourceRef)
	}
	if g.Severity != "high" {
		t.Errorf("finding 2 Severity = %q", g.Severity)
	}
	if g.Status != db.FindingPending {
		t.Errorf("finding 2 Status = %q, want pending (normalized)", g.Status)
	}
	if g.PoELevel != 4 {
		t.Errorf("finding 2 PoELevel = %d, want clamped to 4", g.PoELevel)
	}
	if g.VerificationStatus != db.VerificationUnverified {
		t.Errorf("finding 2 VerificationStatus = %q, want unverified (normalized)", g.VerificationStatus)
	}
	if !strings.Contains(g.Evidence, "GET /report?id=2") {
		t.Errorf("finding 2 Evidence = %q", g.Evidence)
	}
}

func TestRejectNonSummaryReport(t *testing.T) {
	for _, doc := range []string{
		"# Penetration Test Report — something\n\n## Findings\n",
		"## 1. critical path — 2 hop(s)\n",
		"just some text",
		"",
	} {
		if _, err := ParseFindingsSummary(doc); err == nil {
			t.Errorf("expected rejection for %q", firstRunes(doc, 30))
		}
	}
}

func TestParseStripsBOM(t *testing.T) {
	if _, err := ParseFindingsSummary(utf8BOM + fixture); err != nil {
		t.Errorf("BOM-prefixed doc rejected: %v", err)
	}
}

// TestRoundTripFindingsMarkdown exports real DBFindings through FindingsMarkdown
// and parses them back, so the parser and exporter stay in lockstep.
func TestRoundTripFindingsMarkdown(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	// A representative signed WAFIR document, marshalled the way wafir produces it:
	// a single line, no trailing newline. The pattern carries a backtick so the
	// exporter's fence must grow past three, exercising fenced-block recovery.
	wafirDoc := `{"wafir_version":"0.1","id":"wafir-abc123def456","detection":` +
		"{\"class\":\"sqli\",\"match_location\":\"any\",\"operator\":\"detect_sqli\",\"pattern\":\"' OR ```1=1\",\"action\":\"block\"}," +
		`"source":{"exploit":{"traffic_hash":"sha256:` + strings.Repeat("a", 64) + `"}},` +
		`"lifecycle":{"kind":"virtual_patch","status":"validated"},` +
		`"provenance":{"generator":"artex","signature":{"algorithm":"ed25519","public_key_id":"k","value":"sig"}}}`
	src := []*db.DBFinding{
		{
			ID:                  355,
			RefCode:             "ARTEX-F-000355",
			VulnClass:           "sql injection",
			Name:                "SQLi in login",
			Severity:            "critical",
			Summary:             "Concatenated input.",
			Evidence:            "POST /login\n```\n' OR 1=1 --\n```\n",
			Status:              db.FindingConfirmed,
			ReportState:         "submitted",
			PoELevel:            3,
			VerificationStatus:  db.VerificationVerified,
			VerificationNote:    "retest reproduced",
			ConfidenceRationale: "DB returned rows.",
			Counterevidence:     "WAF blocked one shape.",
			Report:              "## Overview\n\nDetails.\n",
			WAFIRRuleDoc:        []byte(wafirDoc),
			CreatedAt:           now,
		},
		{
			ID:        360,
			RefCode:   "ARTEX-F-000360",
			VulnClass: "broken access control",
			Name:      "IDOR",
			Severity:  "high",
			Summary:   "No tenant check.",
			Status:    db.FindingPending,
		},
	}
	md := FindingsMarkdown(src, now)
	imp, err := ParseFindingsSummary(md)
	if err != nil {
		t.Fatalf("parse round-trip: %v", err)
	}
	if len(imp.Findings) != 2 {
		t.Fatalf("round-trip parsed %d findings, want 2; warnings=%v", len(imp.Findings), imp.Warnings)
	}
	a := imp.Findings[0]
	if a.SourceRef != "ARTEX-F-000355" || a.Severity != "critical" || a.VulnClass != "sql injection" {
		t.Errorf("round-trip finding[0] = %+v", a)
	}
	if a.Status != db.FindingConfirmed || a.PoELevel != 3 || a.VerificationStatus != db.VerificationVerified {
		t.Errorf("round-trip finding[0] quality = %+v", a)
	}
	if !strings.Contains(a.Evidence, "' OR 1=1 --") {
		t.Errorf("round-trip evidence lost nested fence: %q", a.Evidence)
	}
	if !strings.Contains(a.Report, "## Overview") {
		t.Errorf("round-trip report = %q", a.Report)
	}
	if a.ConfidenceRationale != "DB returned rows." || a.Counterevidence != "WAF blocked one shape." {
		t.Errorf("round-trip narrative: rationale=%q counter=%q", a.ConfidenceRationale, a.Counterevidence)
	}
	if a.WAFIRRule != wafirDoc {
		t.Errorf("round-trip WAFIR rule mismatch:\n got  %q\n want %q", a.WAFIRRule, wafirDoc)
	}
	if b := imp.Findings[1]; b.WAFIRRule != "" {
		t.Errorf("finding without a rule round-tripped a WAFIR rule: %q", b.WAFIRRule)
	}
}
