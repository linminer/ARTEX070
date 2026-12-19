// Package report also parses the Markdown it exports: ParseFindingsSummary
// reconstructs findings from a "Vulnerability Findings Summary Report" export
// (the FindingsMarkdown output), so one ARTEX instance can import another's
// findings. The parser is the inverse of FindingsMarkdown + the quality/
// detailed-report helpers in this package; keep the two in step.
package report

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ParsedFinding is one vulnerability reconstructed from a findings-summary
// export. Fields map onto db.DBFinding columns; the source instance's reference
// (ARTEX-F-…) is kept as provenance in SourceRef — never reused as a local id,
// which is a generated column.
type ParsedFinding struct {
	SourceRef           string // "ARTEX-F-000355" from **Reference** (provenance)
	SourceTask          string // the source instance's task description, informational
	VulnClass           string
	Name                string
	Severity            string
	Summary             string
	Evidence            string
	Status              string
	ReportState         string
	PoELevel            int
	VerificationStatus  string
	VerificationNote    string
	ConfidenceRationale string
	Counterevidence     string
	Report              string
	WAFIRRule           string    // the embedded signed WAFIR rule JSON, verbatim; "" when none
	FoundAt             time.Time // zero when absent or unparseable
}

// ParsedImport is the result of parsing one exported .md file.
type ParsedImport struct {
	GeneratedAt time.Time
	Total       int // the report's declared **Total findings**, for a sanity check
	Findings    []ParsedFinding
	Warnings    []string // non-fatal: blocks that could not be parsed
}

// SummaryReportHeader is the first line of a findings-summary export; a file
// that does not start with it is rejected (it is an attack-paths, remediation
// or unrelated document, not a findings export we can import).
const SummaryReportHeader = "# Vulnerability Findings Summary Report"

// utf8BOM is a leading byte-order mark some editors prepend; stripped so the
// header check matches.
const utf8BOM = "\xef\xbb\xbf"

const exportTimeLayout = "2006-01-02 15:04:05"

var (
	// findingHeaderRe anchors a finding block: "### 12. [CRITICAL] title". The
	// number + bracketed uppercase severity is specific enough that it does not
	// occur inside a detailed-report body (which carries its own #/##/### headings).
	findingHeaderRe = regexp.MustCompile(`^### \d+\. \[([A-Za-z]+)\] ?(.*)$`)
	bulletRe        = regexp.MustCompile(`^- \*\*([^*]+)\*\*:[ \t]?(.*)$`)
	fenceOpenRe     = regexp.MustCompile("^(`{3,})")
)

// ParseFindingsSummary parses a "Vulnerability Findings Summary Report" export
// into its findings. It errors only when the document is not that kind of
// report; a block it cannot parse becomes a Warning, never a hard failure, so
// one malformed finding does not lose the rest of a file.
func ParseFindingsSummary(md string) (ParsedImport, error) {
	md = strings.ReplaceAll(md, "\r\n", "\n")
	md = strings.TrimPrefix(md, utf8BOM)
	if !strings.HasPrefix(strings.TrimLeft(md, " \t\n"), SummaryReportHeader) {
		return ParsedImport{}, fmt.Errorf("not a findings summary report (expected a %q header)", SummaryReportHeader)
	}
	lines := strings.Split(md, "\n")

	var out ParsedImport
	// Header metadata lives above "## Vulnerability Details".
	for _, ln := range lines {
		if strings.HasPrefix(ln, "## Vulnerability Details") {
			break
		}
		if m := bulletRe.FindStringSubmatch(ln); m != nil {
			switch strings.TrimSpace(m[1]) {
			case "Generated at":
				out.GeneratedAt = parseExportTime(m[2])
			case "Total findings":
				out.Total, _ = strconv.Atoi(strings.TrimSpace(m[2]))
			}
		}
	}

	for _, blk := range splitFindingBlocks(lines) {
		f, err := parseFindingBlock(blk)
		if err != nil {
			out.Warnings = append(out.Warnings, err.Error())
			continue
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}

// splitFindingBlocks slices the document into per-finding line blocks on the
// "### N. [SEV]" anchor, skipping anchors that fall inside a fenced code block
// (evidence and detailed reports contain backtick fences of varying length).
func splitFindingBlocks(lines []string) [][]string {
	var blocks [][]string
	var cur []string
	started := false
	inFence, fenceLen := false, 0
	for _, ln := range lines {
		if inFence {
			if isFenceClose(ln, fenceLen) {
				inFence, fenceLen = false, 0
			}
		} else if m := fenceOpenRe.FindStringSubmatch(ln); m != nil {
			inFence, fenceLen = true, len(m[1])
		} else if findingHeaderRe.MatchString(ln) {
			if started {
				blocks = append(blocks, cur)
			}
			cur = []string{ln}
			started = true
			continue
		}
		if started {
			cur = append(cur, ln)
		}
	}
	if started {
		blocks = append(blocks, cur)
	}
	return blocks
}

// parseFindingBlock turns one "### N. [SEV] title" block into a ParsedFinding.
func parseFindingBlock(blk []string) (ParsedFinding, error) {
	if len(blk) == 0 {
		return ParsedFinding{}, fmt.Errorf("empty finding block")
	}
	m := findingHeaderRe.FindStringSubmatch(blk[0])
	if m == nil {
		return ParsedFinding{}, fmt.Errorf("block does not start with a finding header: %q", firstRunes(blk[0], 60))
	}
	var f ParsedFinding
	f.Severity = strings.ToLower(strings.TrimSpace(m[1]))
	f.Name = strings.TrimSpace(m[2])

	body := blk[1:]
	i := 0
	// Leading "- **Label**: value" bullets.
	for i < len(body) {
		if strings.TrimSpace(body[i]) == "" {
			i++
			continue
		}
		bm := bulletRe.FindStringSubmatch(body[i])
		if bm == nil {
			break
		}
		applyBullet(&f, strings.TrimSpace(bm[1]), strings.TrimSpace(bm[2]))
		i++
	}
	// Summary: free text up to the first section marker.
	var summary []string
	for i < len(body) && !isSectionMarker(body[i]) {
		summary = append(summary, body[i])
		i++
	}
	f.Summary = strings.TrimSpace(strings.Join(summary, "\n"))

	// Sections, each introduced by its own marker line.
	for i < len(body) {
		marker := strings.TrimSpace(body[i])
		i++
		switch marker {
		case "**Evidence:**":
			f.Evidence, i = readFence(body, i)
		case "**Confidence rationale**:":
			f.ConfidenceRationale, i = readUntilMarker(body, i)
		case "**Counterevidence**:":
			f.Counterevidence, i = readUntilMarker(body, i)
		case "**Detailed report:**":
			f.Report, i = readUntilMarker(body, i)
		case "**WAFIR rule:**", "## WAFIR Rule":
			// The signed rule document, embedded verbatim as a fenced JSON block by
			// wafirRuleMarkdown. Recovered as-is; the server verifies its signature and
			// persists it (report stays free of the wafir package and ed25519).
			f.WAFIRRule, i = readFence(body, i)
		case "## Related Traffic Evidence":
			// Bound traffic is not reconstructable from the export; discard it.
			_, i = readUntilMarker(body, i)
		default:
			// A stray top-level line (e.g. a stale-report notice); ignore it.
		}
	}

	normalizeFinding(&f)
	return f, nil
}

// applyBullet maps one "**Label**: value" bullet onto the finding.
func applyBullet(f *ParsedFinding, label, val string) {
	switch label {
	case "Reference":
		f.SourceRef = val
	case "Class":
		f.VulnClass = val
	case "Severity":
		if f.Severity == "" {
			f.Severity = strings.ToLower(val)
		}
	case "Status":
		f.Status = strings.ToLower(val)
	case "Report stage":
		f.ReportState = strings.ToLower(val)
	case "Task":
		f.SourceTask = val
	case "Found at":
		f.FoundAt = parseExportTime(val)
	case "PoE level":
		f.PoELevel, _ = strconv.Atoi(strings.TrimSpace(val))
	case "Verification":
		f.VerificationStatus = verificationStatusFromLabel(val)
	case "Verification note":
		f.VerificationNote = val
	}
	// "Finding record", "Proof", "Generated at" are informational and dropped.
}

// normalizeFinding clamps and whitelists parsed values to what the DB accepts,
// falling back to the same defaults a fresh finding row carries.
func normalizeFinding(f *ParsedFinding) {
	if !db.ValidFindingStatus(f.Status) {
		f.Status = db.FindingPending
	}
	if !db.ValidVerificationStatus(f.VerificationStatus) {
		f.VerificationStatus = db.VerificationUnverified
	}
	if strings.TrimSpace(f.ReportState) == "" {
		f.ReportState = "none"
	}
	if f.PoELevel < 0 {
		f.PoELevel = 0
	}
	if f.PoELevel > 4 {
		f.PoELevel = 4
	}
	f.Severity = strings.ToLower(strings.TrimSpace(f.Severity))
}

// verificationStatusFromLabel reverses report.verificationLabel.
func verificationStatusFromLabel(s string) string {
	switch {
	case strings.HasPrefix(s, "Verified"):
		return db.VerificationVerified
	case strings.HasPrefix(s, "Unverified"):
		return db.VerificationUnverified
	case strings.HasPrefix(s, "Blocked"):
		return db.VerificationBlocked
	case strings.HasPrefix(s, "Not assessed"):
		return db.VerificationNotAssessed
	case strings.HasPrefix(s, "False positive"):
		return db.VerificationFalsePositive
	default:
		// "unknown (quality lookup failed…)" and anything unrecognized.
		return db.VerificationUnverified
	}
}

func parseExportTime(s string) time.Time {
	t, err := time.ParseInLocation(exportTimeLayout, strings.TrimSpace(s), time.UTC)
	if err != nil {
		return time.Time{}
	}
	return t
}

// isSectionMarker reports whether a line introduces a known section.
func isSectionMarker(ln string) bool {
	switch strings.TrimSpace(ln) {
	case "**Evidence:**", "**Confidence rationale**:", "**Counterevidence**:",
		"**Detailed report:**", "**WAFIR rule:**", "## WAFIR Rule", "## Related Traffic Evidence":
		return true
	}
	return false
}

// readFence skips blank lines, then reads one fenced block, returning its inner
// text and the index just past the closing fence. If no fence follows, it
// returns "" and leaves the index at the first non-blank line.
func readFence(body []string, i int) (string, int) {
	for i < len(body) && strings.TrimSpace(body[i]) == "" {
		i++
	}
	if i >= len(body) {
		return "", i
	}
	m := fenceOpenRe.FindStringSubmatch(body[i])
	if m == nil {
		return "", i
	}
	fenceLen := len(m[1])
	i++
	var buf []string
	for i < len(body) {
		if isFenceClose(body[i], fenceLen) {
			i++
			break
		}
		buf = append(buf, body[i])
		i++
	}
	return strings.Join(buf, "\n"), i
}

// readUntilMarker collects lines up to the next top-level section marker,
// skipping markers that fall inside a fenced block. Returns the trimmed text
// and the index of the marker line (or len(body)).
func readUntilMarker(body []string, i int) (string, int) {
	var buf []string
	inFence, fenceLen := false, 0
	for i < len(body) {
		ln := body[i]
		if inFence {
			if isFenceClose(ln, fenceLen) {
				inFence, fenceLen = false, 0
			}
		} else if m := fenceOpenRe.FindStringSubmatch(ln); m != nil {
			inFence, fenceLen = true, len(m[1])
		} else if isSectionMarker(ln) {
			break
		}
		buf = append(buf, ln)
		i++
	}
	return strings.TrimSpace(strings.Join(buf, "\n")), i
}

// isFenceClose reports whether a line closes a fence of at least openLen
// backticks: the line must be only backticks (CommonMark closing fences carry
// no info string), at least as many as the opener.
func isFenceClose(ln string, openLen int) bool {
	s := strings.TrimRight(ln, " \t")
	if len(s) < openLen || s == "" {
		return false
	}
	for _, r := range s {
		if r != '`' {
			return false
		}
	}
	return true
}

func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
