package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/text/unicode/norm"
)

// Rendering for the findings page "Export": renders a batch of findings table rows
// into a summary Markdown, a single-finding Markdown, or CSV. JSON is serialized
// directly from DTOs at the server layer, not here.

// sortFindingsForExport sorts by severity descending, then by time descending, consistent with the summary report's grouping.
// findingRef returns the stable human-readable reference code for a finding,
// falling back to deriving it from the id when the stored column is empty
// (e.g. a row written before the ref_code column existed).
func findingRef(f *db.DBFinding) string {
	if f.RefCode != "" {
		return f.RefCode
	}
	return db.FindingRefCode(f.ID)
}

func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].Severity), severityRank(fs[j].Severity)
		if ri != rj {
			return ri < rj // smaller rank means more severe
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle returns the vulnerability's readable title: name → class → "Uncategorized".
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "Uncategorized"))
}

// wafirRuleMarkdown emits the finding's live WAFIR rule (the portable, signed WAF
// detection synthesized from its proof) as a fenced JSON block under header, or "" when
// no rule is attached. The document is embedded verbatim so a consumer can lift the
// rule out of the report and re-verify it; the importer (report/import.go) is its
// inverse. fencedBlock picks a fence that cannot be broken by the content.
func wafirRuleMarkdown(f *db.DBFinding, header string) string {
	if len(f.WAFIRRuleDoc) == 0 {
		return ""
	}
	return header + "\n\n" + fencedBlock(string(f.WAFIRRuleDoc)) + "\n"
}

// FindingsMarkdown combines a batch of findings into a summary report (summary + grouped by severity,
// each entry with class/status/owning task/evidence/detailed report).
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	return findingsMarkdown(fs, nil, nil, generatedAt)
}

// FindingsMarkdownWithClusters is FindingsMarkdown with a leading root-cause-clusters
// section: the confirmed clusters that group these findings, each with its synthesized
// report and member refs, rendered before the flat per-finding details. clusters/members
// come from db.ClustersForFindings over the same finding set, so every ref the section
// names is present below. With no clusters it is identical to FindingsMarkdown.
func FindingsMarkdownWithClusters(fs []*db.DBFinding, clusters []db.FindingCluster, members map[int64][]db.ClusterMember, generatedAt time.Time) string {
	return findingsMarkdown(fs, clusters, members, generatedAt)
}

func findingsMarkdown(fs []*db.DBFinding, clusters []db.FindingCluster, members map[int64][]db.ClusterMember, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# Vulnerability Findings Summary Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(items))

	// Summary: counts per severity.
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## Summary\n\n")
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	b.WriteString("\n")

	b.WriteString(clustersMarkdown(clusters, members))

	if len(items) == 0 {
		b.WriteString("_No matching vulnerabilities._\n")
		return b.String()
	}

	b.WriteString("## Vulnerability Details\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		fmt.Fprintf(&b, "- **Reference**: %s\n", findingRef(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **Class**: %s\n", f.VulnClass)
		}
		fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
		fmt.Fprintf(&b, "- **Report stage**: %s\n", nz(f.ReportState, "none"))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **Task**: %s\n", desc)
		}
		fmt.Fprintf(&b, "- **Found at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		q := qualityFromDBFinding(f)
		b.WriteString(qualityBullets(q, false))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**Evidence:**\n\n%s\n", fencedBlock(e))
		}
		b.WriteString(qualityNarrative(q))
		b.WriteString(detailedReportFull(f.Report, "**Detailed report:**"))
		b.WriteString(wafirRuleMarkdown(f, "**WAFIR rule:**"))
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// clustersMarkdown renders the root-cause-clusters section: one subsection per confirmed
// cluster, with its synthesized report (or the proposed root cause when synthesis has not
// run), blast radius, and the member findings present in this report (by ref). Empty when
// no clusters group these findings, so the section appears only when it has content.
func clustersMarkdown(clusters []db.FindingCluster, members map[int64][]db.ClusterMember) string {
	// Only clusters that actually have in-scope members to show.
	type shown struct {
		c  db.FindingCluster
		ms []db.ClusterMember
	}
	var vis []shown
	for _, c := range clusters {
		if ms := members[c.ID]; len(ms) > 0 {
			vis = append(vis, shown{c, ms})
		}
	}
	if len(vis) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Root-Cause Clusters\n\n")
	b.WriteString("_Findings that share one underlying defect, grouped for remediation. Fixing the root cause closes the whole cluster._\n\n")
	for i, v := range vis {
		c := v.c
		title := strings.TrimSpace(c.Title)
		if title == "" {
			title = "Untitled cluster"
		}
		fmt.Fprintf(&b, "### C%d. [%s] %s\n\n", i+1, strings.ToUpper(nz(c.Severity, "info")), title)
		if rc := strings.TrimSpace(c.RootCause); rc != "" {
			fmt.Fprintf(&b, "- **Root cause**: %s\n", rc)
		}
		refs := make([]string, 0, len(v.ms))
		for _, m := range v.ms {
			refs = append(refs, nz(m.RefCode, db.FindingRefCode(m.FindingID)))
		}
		fmt.Fprintf(&b, "- **Member findings (%d)**: %s\n", len(refs), strings.Join(refs, ", "))
		if br := blastRadiusLine(c.BlastRadius); br != "" {
			fmt.Fprintf(&b, "- **Blast radius**: %s\n", br)
		}
		b.WriteString("\n")
		if rep := strings.TrimSpace(c.SynthesizedReport); rep != "" {
			fmt.Fprintf(&b, "%s\n\n", rep)
		}
		b.WriteString("---\n\n")
	}
	return b.String()
}

// blastRadiusLine renders a cluster's blast-radius JSON object as a compact "key: value"
// line (e.g. "findings: 7, endpoints: 12"). Returns "" for empty/invalid/non-object JSON.
func blastRadiusLine(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) == 0 {
		return ""
	}
	// Stable order: a few known keys first, then the rest sorted.
	var parts []string
	seen := map[string]bool{}
	for _, k := range []string{"findings", "endpoints", "assets", "hosts"} {
		if v, ok := obj[k]; ok {
			parts = append(parts, fmt.Sprintf("%s: %s", k, blastVal(v)))
			seen[k] = true
		}
	}
	rest := make([]string, 0, len(obj))
	for k := range obj {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		parts = append(parts, fmt.Sprintf("%s: %s", k, blastVal(obj[k])))
	}
	return strings.Join(parts, ", ")
}

// blastVal renders a JSON scalar for the blast-radius line; a float with no fraction prints
// as an integer (JSON numbers decode to float64).
func blastVal(v any) string {
	if f, ok := v.(float64); ok && f == float64(int64(f)) {
		return strconv.FormatInt(int64(f), 10)
	}
	return fmt.Sprintf("%v", v)
}

// SingleFindingMarkdown renders a single vulnerability as a standalone Markdown (used for "one file per vulnerability" packaging).
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	fmt.Fprintf(&b, "- **Reference**: %s\n", findingRef(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **Class**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **Severity**: %s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
	fmt.Fprintf(&b, "- **Report stage**: %s\n", nz(f.ReportState, "none"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **Task**: %s\n", desc)
	}
	fmt.Fprintf(&b, "- **Found at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	q := qualityFromDBFinding(f)
	b.WriteString(qualityBullets(q, false))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## Summary\n\n%s\n\n", s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n\n%s\n", fencedBlock(e))
	}
	b.WriteString(qualityNarrative(q))
	b.WriteString(detailedReportFull(f.Report, "## Detailed Report"))
	b.WriteString(wafirRuleMarkdown(f, "## WAFIR Rule"))
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

const maxFindingFilenameBaseBytes = 120

// stripCombiningAndFormat drops uncombined non-spacing marks (e.g. Arabic
// diacritics after NFC composition) and format controls (e.g. BiDi RLO/LRO)
// so they are omitted rather than turned into underscores between letters.
func stripCombiningAndFormat(s string) string {
	s = norm.NFC.String(s)
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		n = i
	}
	if n == 0 && len(s) > 0 {
		_, size := utf8.DecodeRuneInString(s)
		if size <= maxBytes {
			return s[:size]
		}
		return ""
	}
	return s[:n]
}

// FindingFilename generates a safe .md filename for "one file per vulnerability", e.g.
// `critical_SQL_injection_123.md`. Strips path separators, combining diacritics, and
// control characters to avoid illegal paths inside the zip while preserving the ID suffix.
func FindingFilename(f *db.DBFinding) string {
	sev := unsafeFilenameChars.ReplaceAllString(stripCombiningAndFormat(nz(f.Severity, "info")), "_")
	sev = strings.Trim(sev, "._")
	if sev == "" {
		sev = "info"
	}
	title := unsafeFilenameChars.ReplaceAllString(stripCombiningAndFormat(findingTitle(f)), "_")
	title = strings.Trim(title, "._")
	suffix := fmt.Sprintf("_%d", f.ID)
	prefix := sev
	if title != "" {
		prefix = sev + "_" + title
	}
	budget := maxFindingFilenameBaseBytes - len(suffix)
	if len(prefix) > budget {
		prefix = strings.TrimRight(truncateUTF8Bytes(prefix, budget), "._")
	}
	var name string
	if prefix == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	} else {
		name = prefix + suffix
	}
	// Defensive: strip one more path layer to rule out zip slip.
	name = path.Base(name)
	if name == "" || name == "." || name == ".." {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	return name + ".md"
}

// FindingsCSV renders a batch of findings as CSV (with a UTF-8 BOM so Excel detects the encoding correctly).
// It omits the long report/evidence full text and keeps only summary-level fields; use Markdown/JSON export for full text.
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"Reference", "ID", "Name", "Class", "Severity", "Status", "Report Stage", "Task", "Found At", "Summary", "Traffic Evidence Count", "Traffic Evidence IDs"})
	for _, f := range items {
		_ = w.Write([]string{
			csvCell(findingRef(f)),
			fmt.Sprintf("%d", f.ID),
			csvCell(findingTitle(f)),
			csvCell(f.VulnClass),
			csvCell(nz(f.Severity, "info")),
			csvCell(nz(f.Status, "pending")),
			csvCell(nz(f.ReportState, "none")),
			csvCell(f.TaskDescription),
			csvCell(f.CreatedAt.Format("2006-01-02 15:04:05")),
			csvCell(strings.TrimSpace(f.Summary)),
			fmt.Sprint(len(f.TrafficBindings)),
			csvCell(findingTrafficIDs(f)),
		})
	}
	w.Flush()
	return buf.Bytes()
}

// csvCell prefixes cells that spreadsheet apps treat as formulas. encoding/csv
// only quotes delimiters; Excel/LibreOffice still evaluate a leading
// '=', '+', '-', '@', tab, or CR when the file is opened.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := reportStale(f.Report, f.EvidenceVersion, f.ReportEvidenceVersion)
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## Related Traffic Evidence\n\n")
	fmt.Fprintf(&out, "Evidence version: %d; bindings: %d.\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	out.WriteString(staleReportNotice(stale))
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — `%s %s`, status %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [Request message](evidence/%d/%d/request.http) · [Response message](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}

// fencedBlock wraps s in a Markdown code fence that is longer than any run of
// backticks inside s, so evidence that itself contains a ``` line (a captured
// response body, a README, a prompt) cannot close the block early and turn the
// rest of the text into live Markdown. The result ends with a newline.
func fencedBlock(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	return fence + "\n" + s + "\n" + fence + "\n"
}
