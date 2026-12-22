package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Root-cause cluster synthesis, prompt half (Phase C).
//
// Phase B grouped findings into root-cause families (title, root cause, members). This
// file is the transport-independent half of the per-cluster synthesis pass: the reader
// that assembles one cluster's members with their evidence excerpts, the system prompt
// that writes the client-facing root-cause narrative (the shared defect, its aggregate
// blast radius, and the single remediation that closes the whole family), and the tolerant
// parser. The provider-agnostic LLM call lives in the server layer; this half unit-tests
// with a canned reply, and the markers below are asserted by a prompt test.
//
// Synthesis is one call PER cluster (each needs its own grounded narrative), unlike the
// clusterer's one call over the whole corpus.

// ClusterSynthMember is one member finding as the synthesizer reads it: identity plus the
// root-cause/evidence excerpts it must ground the narrative in.
type ClusterSynthMember struct {
	FindingID int64
	RefCode   string
	Severity  string
	VulnClass string
	Name      string
	Summary   string
	Evidence  string
	Assets    string
}

// ClusterMembersForSynthesis returns a cluster's members with the evidence the synthesizer
// needs, canonical first then by severity (same order as ClusterMembers). Excerpts are
// truncated to keep the prompt bounded. Empty when the cluster has no members.
func (d *DB) ClusterMembersForSynthesis(clusterID int64) ([]ClusterSynthMember, error) {
	if clusterID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT m.finding_id, COALESCE(f.ref_code, ''), COALESCE(f.severity, ''),
       COALESCE(f.vulnclass, ''), COALESCE(f.name, ''), COALESCE(f.summary, ''),
       COALESCE(f.evidence, '')
FROM finding_cluster_members m
JOIN findings f ON f.id = m.finding_id
WHERE m.cluster_id = $1
ORDER BY (m.role = 'canonical') DESC,
         CASE lower(COALESCE(f.severity, ''))
           WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4
         END,
         m.finding_id`, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClusterSynthMember{}
	for rows.Next() {
		var m ClusterSynthMember
		if err := rows.Scan(&m.FindingID, &m.RefCode, &m.Severity, &m.VulnClass, &m.Name, &m.Summary, &m.Evidence); err != nil {
			return nil, err
		}
		m.Summary = truncateExcerpt(m.Summary, clusterExcerptMax)
		m.Evidence = truncateExcerpt(m.Evidence, clusterExcerptMax)
		out = append(out, m)
	}
	return out, rows.Err()
}

// clusterSynthPromptMarkers are load-bearing phrases the synthesis system prompt must
// keep: one shared defect, a single remediation that closes the whole family, and
// grounding in the members' evidence (no invented impact). Asserted by a prompt test.
var clusterSynthPromptMarkers = []string{
	"shared root cause",
	"SINGLE remediation that closes the whole family",
	"grounded in the evidence",
	"do not invent",
}

// clusterSynthSystemPrompt instructs the model to write one cluster's client-facing
// root-cause report and return it as a single JSON object.
const clusterSynthSystemPrompt = `You are a penetration-test lead writing the root-cause section of a client report. You are given one confirmed cluster — a family of findings a prior pass judged to share one underlying defect — with each member's evidence. Write the aggregate report a decision-maker reads instead of the N separate findings.

Produce, all grounded in the evidence given (do not invent impact, assets, or endpoints the findings do not show):
- "synthesized_report": a tight narrative (a few short paragraphs, Markdown allowed) stating the ONE shared root cause — the underlying defect that produced every member — then how it manifests across the members (reference them by their ARTEX-F ref codes), then the aggregate impact. Explain the defect once; do not restate each finding.
- "severity": the family's aggregate severity (critical|high|medium|low) — usually the worst member, higher if the findings compound.
- "remediation": the SINGLE remediation that closes the whole family — the one fix at the root, not a per-finding checklist.
- "blast_radius": a small JSON object quantifying reach from the evidence, e.g. {"findings":N,"endpoints":N,"assets":N}. Use only counts the evidence supports; omit a key you cannot ground.

Output ONLY a JSON object with those keys, no prose outside it:
{"synthesized_report":"<narrative>","severity":"high","remediation":"<the single root fix>","blast_radius":{"findings":0,"endpoints":0,"assets":0}}`

// BuildClusterSynthesisPrompt renders the synthesis system prompt and one cluster's digest
// (its proposed title + root cause, then each member with its evidence excerpt).
func BuildClusterSynthesisPrompt(c FindingCluster, members []ClusterSynthMember) (system, user string) {
	var b strings.Builder
	fmt.Fprintf(&b, "Cluster: %s\n", nonEmpty(c.Title, "(untitled)"))
	if rc := strings.TrimSpace(c.RootCause); rc != "" {
		fmt.Fprintf(&b, "Proposed root cause: %s\n", rc)
	}
	fmt.Fprintf(&b, "\n%d member findings:\n\n", len(members))
	for _, m := range members {
		ref := m.RefCode
		if ref == "" {
			ref = fmt.Sprintf("ARTEX-F-%06d", m.FindingID)
		}
		fmt.Fprintf(&b, "[%s] severity=%s class=%q name=%q\n",
			ref, nonEmpty(m.Severity, "unknown"), nonEmpty(m.VulnClass, "?"), nonEmpty(m.Name, "?"))
		if m.Summary != "" {
			fmt.Fprintf(&b, "    root-cause/evidence: %s\n", m.Summary)
		}
		if m.Evidence != "" {
			fmt.Fprintf(&b, "    evidence: %s\n", m.Evidence)
		}
	}
	return clusterSynthSystemPrompt, b.String()
}

// ParsedClusterSynthesis is the synthesizer's reply: the narrative, refined severity, the
// single remediation, and the blast-radius JSON.
type ParsedClusterSynthesis struct {
	SynthesizedReport string          `json:"synthesized_report"`
	Severity          string          `json:"severity"`
	Remediation       string          `json:"remediation"`
	BlastRadius       json.RawMessage `json:"blast_radius"`
}

// Report is the full narrative to store: the synthesized report with the single
// remediation appended as its own section when the model returned one separately.
func (p ParsedClusterSynthesis) Report() string {
	report := strings.TrimSpace(p.SynthesizedReport)
	rem := strings.TrimSpace(p.Remediation)
	if rem == "" {
		return report
	}
	if report == "" {
		return "**Remediation:** " + rem
	}
	return report + "\n\n**Remediation:** " + rem
}

// ParseClusterSynthesis pulls the synthesis object out of a model reply, tolerating prose
// and code fences around it. A reply with no object is an error (synthesis is requested
// for one cluster and must produce something), unlike the clusterer's "no families" case.
func ParseClusterSynthesis(raw string) (ParsedClusterSynthesis, error) {
	s := strings.TrimSpace(raw)
	var out ParsedClusterSynthesis
	if s == "" {
		return out, fmt.Errorf("empty synthesis reply")
	}
	if err := json.Unmarshal([]byte(s), &out); err == nil {
		return out, nil
	}
	if i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}'); i >= 0 && j > i {
		if err := json.Unmarshal([]byte(s[i:j+1]), &out); err == nil {
			return out, nil
		}
	}
	return out, fmt.Errorf("no parseable synthesis object in model reply")
}
