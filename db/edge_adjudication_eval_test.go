package db

import (
	"strings"
	"testing"
)

// The pure grader: labeled edges keyed by link id are matched to a backend's dry-run
// verdicts. A right verdict is a true positive, a wrong one a mismatch, and a labeled
// edge the backend didn't rule on is an abstention (not counted against accuracy, but a
// miss). Per-verdict precision/recall are reported for all three classes, even one the
// backend never used.
func TestScoreEdgeAdjudications(t *testing.T) {
	proposals := []EdgeVerdict{
		{FindingLinkID: 1, Verdict: EdgeVerdictConfirmed},
		{FindingLinkID: 2, Verdict: EdgeVerdictRefuted},
		{FindingLinkID: 3, Verdict: EdgeVerdictConfirmed},  // truth says revised — a mismatch
		{FindingLinkID: 99, Verdict: EdgeVerdictConfirmed}, // not labeled — ignored
		{FindingLinkID: 0, Verdict: EdgeVerdictConfirmed},  // junk — dropped
	}
	truth := []GroundTruthVerdict{
		{LinkID: 1, Verdict: "confirmed"},
		{LinkID: 2, Verdict: "REFUTED"}, // case-insensitive
		{LinkID: 3, Verdict: "revised"},
		{LinkID: 4, Verdict: "confirmed"}, // no proposal — abstention
		{LinkID: 0, Verdict: "confirmed"}, // junk — dropped from ground truth
	}

	s := ScoreEdgeAdjudications(proposals, truth)

	if s.GroundTruth != 4 {
		t.Errorf("ground truth = %d, want 4 (junk label dropped)", s.GroundTruth)
	}
	if s.Graded != 3 || s.Correct != 2 || s.Abstained != 1 {
		t.Errorf("graded/correct/abstained = %d/%d/%d, want 3/2/1", s.Graded, s.Correct, s.Abstained)
	}
	if s.Accuracy < 0.66 || s.Accuracy > 0.67 {
		t.Errorf("accuracy = %.4f, want ~0.6667", s.Accuracy)
	}

	conf := s.ByVerdict[EdgeVerdictConfirmed]
	if conf.Expected != 2 || conf.Predicted != 2 || conf.Correct != 1 {
		t.Errorf("confirmed stat = %+v, want expected=2 predicted=2 correct=1", conf)
	}
	if conf.Precision != 0.5 || conf.Recall != 0.5 {
		t.Errorf("confirmed precision/recall = %.2f/%.2f, want 0.5/0.5", conf.Precision, conf.Recall)
	}
	ref := s.ByVerdict[EdgeVerdictRefuted]
	if ref.Correct != 1 || ref.Precision != 1 || ref.Recall != 1 {
		t.Errorf("refuted stat = %+v, want a clean 1/1", ref)
	}
	rev, ok := s.ByVerdict[EdgeVerdictRevised]
	if !ok || rev.Expected != 1 || rev.Correct != 0 {
		t.Errorf("revised stat = %+v (present=%v), want expected=1 correct=0 present", rev, ok)
	}

	joined := strings.Join(s.Mismatches, " | ")
	if !strings.Contains(joined, "edge 3: expected revised, got confirmed") {
		t.Errorf("mismatches missing the wrong verdict: %q", joined)
	}
	if !strings.Contains(joined, "edge 4: expected confirmed, no verdict") {
		t.Errorf("mismatches missing the abstention: %q", joined)
	}
}

// An empty ground truth yields an empty, zero score rather than a divide-by-zero.
func TestScoreEdgeAdjudicationsEmpty(t *testing.T) {
	s := ScoreEdgeAdjudications(nil, nil)
	if s.GroundTruth != 0 || s.Graded != 0 || s.Accuracy != 0 {
		t.Errorf("empty score = %+v, want all zero", s)
	}
	// The three classes are always present so the report shape is stable.
	for _, v := range []string{EdgeVerdictConfirmed, EdgeVerdictRefuted, EdgeVerdictRevised} {
		if _, ok := s.ByVerdict[v]; !ok {
			t.Errorf("by_verdict missing %q", v)
		}
	}
}

// The eval loader returns a labeled edge by id REGARDLESS of adjudication status (unlike
// the backlog query, which drops an adjudicated edge), and the UI read model lists an edge
// only once it carries a verdict — with the raw heuristic assertion preserved beside it.
func TestEdgeAdjudicationEvalAndListReaders(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, mkE := seedEdgeTask(t, d, "edge adj eval readers")
	src := mkF("information disclosure", "leaked token", "high")
	dst := mkF("broken access control", "admin via token", "critical")
	link := mkE(src, dst, FindingLinkSourceInferred)

	// By-id loader finds the edge BEFORE any adjudication.
	cands, err := d.EdgeAdjudicationCandidatesByLinkIDs([]int64{link})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].LinkID != link {
		t.Fatalf("by-id candidates = %+v, want the one edge %d", cands, link)
	}
	if cands[0].From.FindingID != src || cands[0].To.Name != "admin via token" {
		t.Errorf("endpoint metadata not carried: %+v", cands[0])
	}

	// The UI listing is empty until the edge is adjudicated.
	before, err := d.AdjudicatedEdges(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range before {
		if e.LinkID == link {
			t.Fatal("edge should not be listed before adjudication")
		}
	}

	if _, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: link, Verdict: EdgeVerdictRefuted, Rationale: "anonymous exploit — no dependency", Model: "m-eval"},
	}); err != nil {
		t.Fatal(err)
	}

	// Still a candidate for eval AFTER adjudication (the fixed-set property).
	cands2, err := d.EdgeAdjudicationCandidatesByLinkIDs([]int64{link})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands2) != 1 {
		t.Errorf("eval loader dropped an adjudicated edge: %+v", cands2)
	}

	// Now listed, refuted, with the raw heuristic assertion preserved.
	after, err := d.AdjudicatedEdges(0)
	if err != nil {
		t.Fatal(err)
	}
	var got *AdjudicatedEdge
	for i := range after {
		if after[i].LinkID == link {
			got = &after[i]
			break
		}
	}
	if got == nil {
		t.Fatal("adjudicated edge missing from the listing")
	}
	if got.Verdict != EdgeVerdictRefuted {
		t.Errorf("verdict = %q, want refuted", got.Verdict)
	}
	if got.RawKind != FindingLinkEnables {
		t.Errorf("raw kind = %q, want enables preserved", got.RawKind)
	}
	if got.RawConfidence == nil || *got.RawConfidence != 0.4 {
		t.Errorf("raw confidence = %v, want 0.4 preserved", got.RawConfidence)
	}
	if got.Model != "m-eval" || !strings.Contains(got.Rationale, "anonymous exploit") {
		t.Errorf("model/rationale not carried: model=%q rationale=%q", got.Model, got.Rationale)
	}
	if got.From.RefCode == "" || got.To.Severity != "critical" {
		t.Errorf("endpoint metadata not carried: from=%+v to=%+v", got.From, got.To)
	}
}
