package db

import (
	"fmt"
	"sort"
	"strings"
)

// Evidence-grounded edge adjudicator (Phase D): the backend-comparison eval harness,
// scoring half. Mirrors chain_eval.go.
//
// The adjudicator runs against any configured backend (profile_id), which raises the
// same question the chain reasoner's eval answers: which model judges edges most
// accurately on THIS engagement's proof? An operator labels a set of edges with the
// verdict they KNOW is right (ground truth), each backend re-adjudicates those exact
// edges dry (no persist, no overlay written), and its verdicts are graded against the
// labels — overall accuracy plus a per-verdict precision/recall, so "does it catch the
// edges that should be REFUTED?" is answerable, not just "how often is it right?". The
// dry run and the provider call live in the server layer (server/edge_adjudicator_eval.go);
// this half is the pure grader, unit-tested with canned verdicts.

// GroundTruthVerdict is one operator-labeled edge for grading a backend: the finding_links
// edge id and the verdict the operator knows is correct (confirmed | refuted | revised).
// Keyed by link id — unambiguous (a finding pair can carry several edges) and the id the
// adjudicated-edges list surfaces — so an operator labels straight from what they see.
type GroundTruthVerdict struct {
	LinkID  int64  `json:"link_id"`
	Verdict string `json:"verdict"`
}

// VerdictStat is one verdict class's confusion-derived grade: how many edges the operator
// labeled with this verdict (Expected), how many the backend assigned it (Predicted), how
// many of those were right (Correct), and the resulting precision/recall/F1 (0..1).
type VerdictStat struct {
	Expected  int     `json:"expected"`
	Predicted int     `json:"predicted"`
	Correct   int     `json:"correct"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

// EdgeAdjEvalScore is one backend's grade against an operator's labeled edge set. Graded
// is the labeled edges the backend ruled on; Abstained is those it returned no verdict for
// (the judge abstains rather than guess, so an abstention is not a wrong answer but it is a
// miss). Accuracy is Correct/Graded. ByVerdict always carries all three classes so
// refuted-detection is visible even at zero. Mismatches lists readable
// "edge N: expected X, got Y" (and the abstentions), so an operator sees exactly where a
// backend disagreed with the ground truth.
type EdgeAdjEvalScore struct {
	GroundTruth int                    `json:"ground_truth"` // labeled edges that could be graded
	Graded      int                    `json:"graded"`       // labeled edges the backend ruled on
	Correct     int                    `json:"correct"`
	Abstained   int                    `json:"abstained"`
	Accuracy    float64                `json:"accuracy"`
	ByVerdict   map[string]VerdictStat `json:"by_verdict"`
	Mismatches  []string               `json:"mismatches"`
}

// dedupeGroundTruth collapses labels to one per link id (last wins), dropping an
// unusable link id or an unrecognized verdict so a malformed label never counts as an
// impossible-to-hit edge. Order is by link id for a stable mismatch listing.
func dedupeGroundTruth(truth []GroundTruthVerdict) []GroundTruthVerdict {
	by := make(map[int64]string, len(truth))
	for _, g := range truth {
		v := strings.ToLower(strings.TrimSpace(g.Verdict))
		if g.LinkID <= 0 || !ValidEdgeVerdict(v) {
			continue
		}
		by[g.LinkID] = v
	}
	ids := make([]int64, 0, len(by))
	for id := range by {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]GroundTruthVerdict, 0, len(ids))
	for _, id := range ids {
		out = append(out, GroundTruthVerdict{LinkID: id, Verdict: by[id]})
	}
	return out
}

// ScoreEdgeAdjudications grades a backend's dry-run verdicts against the operator's
// labeled edges. It is pure (no DB) so it can be unit-tested directly: proposals and
// ground truth are both keyed by finding_links id, so no reference resolution is needed.
// A proposal for an unlabeled edge is ignored (not every adjudicated edge is in the
// ground-truth set); a labeled edge the backend returned no verdict for counts as an
// abstention, not a wrong answer. Each verdict class carries its own precision/recall so
// an operator can see, e.g., whether a model reliably REFUTES the edges that deserve it.
func ScoreEdgeAdjudications(proposals []EdgeVerdict, truth []GroundTruthVerdict) EdgeAdjEvalScore {
	// The backend's verdict per labeled edge (one call adjudicates one edge; last wins if
	// a backend somehow returned several for the same link).
	predicted := make(map[int64]string, len(proposals))
	for _, p := range proposals {
		v := strings.ToLower(strings.TrimSpace(p.Verdict))
		if p.FindingLinkID <= 0 || !ValidEdgeVerdict(v) {
			continue
		}
		predicted[p.FindingLinkID] = v
	}

	labels := dedupeGroundTruth(truth)
	score := EdgeAdjEvalScore{GroundTruth: len(labels)}
	// Pre-seed all three classes so a verdict the backend never used (often 'refuted')
	// still shows its recall, rather than vanishing from the report.
	stats := map[string]*VerdictStat{
		EdgeVerdictConfirmed: {},
		EdgeVerdictRefuted:   {},
		EdgeVerdictRevised:   {},
	}
	statFor := func(v string) *VerdictStat {
		s := stats[v]
		if s == nil {
			s = &VerdictStat{}
			stats[v] = s
		}
		return s
	}

	for _, g := range labels {
		statFor(g.Verdict).Expected++
		pred, ruled := predicted[g.LinkID]
		if !ruled {
			score.Abstained++
			score.Mismatches = append(score.Mismatches,
				fmt.Sprintf("edge %d: expected %s, no verdict", g.LinkID, g.Verdict))
			continue
		}
		score.Graded++
		statFor(pred).Predicted++
		if pred == g.Verdict {
			score.Correct++
			statFor(pred).Correct++
		} else {
			score.Mismatches = append(score.Mismatches,
				fmt.Sprintf("edge %d: expected %s, got %s", g.LinkID, g.Verdict, pred))
		}
	}

	score.Accuracy = ratio(score.Correct, score.Graded)
	score.ByVerdict = make(map[string]VerdictStat, len(stats))
	for v, s := range stats {
		s.Precision = ratio(s.Correct, s.Predicted)
		s.Recall = ratio(s.Correct, s.Expected)
		if s.Precision+s.Recall > 0 {
			s.F1 = 2 * s.Precision * s.Recall / (s.Precision + s.Recall)
		}
		score.ByVerdict[v] = *s
	}
	return score
}

// EdgeAdjudicationCandidatesByLinkIDs loads specific finding→finding edges as
// adjudication candidates, by their finding_links ids, REGARDLESS of whether they have
// already been adjudicated. The backlog query (EdgeAdjudicationCandidates) excludes an
// adjudicated edge so a re-run only works the backlog; the eval harness needs the
// opposite — it grades a fixed, operator-labeled set every run, including edges already
// adjudicated in production — so it has its own loader. Asset-target edges (no "B proof"
// to compare) and unknown ids are silently dropped. Endpoint metadata is carried for the
// prompt, exactly as EdgeAdjudicationCandidates does.
func (d *DB) EdgeAdjudicationCandidatesByLinkIDs(ids []int64) ([]EdgeAdjudicationCandidate, error) {
	out := []EdgeAdjudicationCandidate{}
	if len(ids) == 0 {
		return out, nil
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	q := fmt.Sprintf(`
SELECT l.id, l.kind, l.confidence, l.source,
       ff.id, COALESCE(ff.ref_code, ''), COALESCE(ff.severity, ''), COALESCE(ff.vulnclass, ''), COALESCE(ff.name, ''),
       tf.id, COALESCE(tf.ref_code, ''), COALESCE(tf.severity, ''), COALESCE(tf.vulnclass, ''), COALESCE(tf.name, '')
FROM finding_links l
JOIN findings ff ON ff.id = l.from_finding_id
JOIN findings tf ON tf.id = l.to_finding_id
WHERE l.to_finding_id IS NOT NULL
  AND l.id IN (%s)
ORDER BY l.id`, strings.Join(ph, ","))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c EdgeAdjudicationCandidate
		if err := rows.Scan(
			&c.LinkID, &c.Kind, &c.Confidence, &c.Source,
			&c.From.FindingID, &c.From.RefCode, &c.From.Severity, &c.From.VulnClass, &c.From.Name,
			&c.To.FindingID, &c.To.RefCode, &c.To.Severity, &c.To.VulnClass, &c.To.Name,
		); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
