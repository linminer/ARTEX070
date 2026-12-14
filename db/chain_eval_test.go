package db

import (
	"fmt"
	"testing"
)

// --- pure grader tests (no database) ---

func TestScoreChainEdges(t *testing.T) {
	e := func(from, to int64, kind string, requireKind bool) chainEdge {
		return chainEdge{from: from, to: to, kind: kind, requireKind: requireKind, label: fmt.Sprintf("%d->%d", from, to)}
	}

	t.Run("perfect recall and precision", func(t *testing.T) {
		got := scoreChainEdges(
			[]chainEdge{e(1, 2, "enables", false), e(2, 3, "pivots_to", false)},
			[]chainEdge{e(1, 2, "", false), e(2, 3, "", false)},
		)
		if got.TruePositives != 2 || got.FalsePositives != 0 || got.FalseNegatives != 0 {
			t.Fatalf("tp/fp/fn = %d/%d/%d, want 2/0/0", got.TruePositives, got.FalsePositives, got.FalseNegatives)
		}
		if got.Precision != 1 || got.Recall != 1 || got.F1 != 1 {
			t.Errorf("P/R/F1 = %.2f/%.2f/%.2f, want 1/1/1", got.Precision, got.Recall, got.F1)
		}
	})

	t.Run("direction matters", func(t *testing.T) {
		got := scoreChainEdges([]chainEdge{e(2, 1, "enables", false)}, []chainEdge{e(1, 2, "", false)})
		if got.TruePositives != 0 || got.FalseNegatives != 1 || got.FalsePositives != 1 {
			t.Errorf("reversed edge should not match: tp/fp/fn = %d/%d/%d, want 0/1/1",
				got.TruePositives, got.FalsePositives, got.FalseNegatives)
		}
	})

	t.Run("kind required and mismatched", func(t *testing.T) {
		got := scoreChainEdges([]chainEdge{e(1, 2, "pivots_to", false)}, []chainEdge{e(1, 2, "enables", true)})
		if got.TruePositives != 0 || got.FalseNegatives != 1 || got.FalsePositives != 1 {
			t.Errorf("kind mismatch should not match: tp/fp/fn = %d/%d/%d, want 0/1/1",
				got.TruePositives, got.FalsePositives, got.FalseNegatives)
		}
	})

	t.Run("kind not required matches any kind", func(t *testing.T) {
		got := scoreChainEdges([]chainEdge{e(1, 2, "escalates", false)}, []chainEdge{e(1, 2, "", false)})
		if got.TruePositives != 1 {
			t.Errorf("kind-insensitive truth should match: tp = %d, want 1", got.TruePositives)
		}
	})

	t.Run("partial — one hit, one miss, one spurious", func(t *testing.T) {
		got := scoreChainEdges(
			[]chainEdge{e(1, 2, "enables", false), e(1, 3, "enables", false)},
			[]chainEdge{e(1, 2, "", false), e(2, 3, "", false)},
		)
		if got.TruePositives != 1 || got.FalseNegatives != 1 || got.FalsePositives != 1 {
			t.Fatalf("tp/fp/fn = %d/%d/%d, want 1/1/1", got.TruePositives, got.FalsePositives, got.FalseNegatives)
		}
		if got.Precision != 0.5 || got.Recall != 0.5 || got.F1 != 0.5 {
			t.Errorf("P/R/F1 = %.2f/%.2f/%.2f, want 0.5/0.5/0.5", got.Precision, got.Recall, got.F1)
		}
		if len(got.Missed) != 1 || len(got.Spurious) != 1 || len(got.Matched) != 1 {
			t.Errorf("label lists wrong: matched=%v missed=%v spurious=%v", got.Matched, got.Missed, got.Spurious)
		}
	})

	t.Run("no proposals", func(t *testing.T) {
		got := scoreChainEdges(nil, []chainEdge{e(1, 2, "", false)})
		if got.TruePositives != 0 || got.FalseNegatives != 1 || got.Precision != 0 || got.Recall != 0 || got.F1 != 0 {
			t.Errorf("empty proposals: %+v", got)
		}
	})

	t.Run("duplicate proposals are deduped", func(t *testing.T) {
		got := scoreChainEdges(
			[]chainEdge{e(1, 2, "enables", false), e(1, 2, "enables", false)},
			[]chainEdge{e(1, 2, "", false)},
		)
		if got.Proposed != 1 || got.TruePositives != 1 || got.FalsePositives != 0 {
			t.Errorf("dup proposals should collapse: proposed=%d tp=%d fp=%d, want 1/1/0",
				got.Proposed, got.TruePositives, got.FalsePositives)
		}
	})
}

// --- DB-backed test (skip when Postgres is unavailable) ---

func TestScoreChainProposals(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("chain eval", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(vulnclass, name, severity string) int64 {
		id, err := d.AddFinding(tk.ID, 0, vulnclass, name, severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}
	a := mk("RCE", "rce", "critical")
	b := mk("working credential", "creds", "medium")
	c := mk("XSS", "xss", "low")

	proposals := []ChainProposal{
		{FromRef: fmt.Sprint(a), ToRef: fmt.Sprint(b), Kind: "enables"},    // matches truth a->b
		{FromRef: fmt.Sprint(b), ToRef: fmt.Sprint(c), Kind: "pivots_to"},  // matches truth b->c (pivots_to)
		{FromRef: fmt.Sprint(a), ToRef: fmt.Sprint(c), Kind: "enables"},    // spurious (not in truth)
		{FromRef: fmt.Sprint(a), ToRef: fmt.Sprint(a), Kind: "enables"},    // self → dropped before scoring
		{FromRef: fmt.Sprint(a), ToRef: "ARTEX-F-999999", Kind: "enables"}, // unknown target → dropped
	}
	truth := []GroundTruthEdge{
		{From: fmt.Sprint(a), To: fmt.Sprint(b)},                     // any kind
		{From: fmt.Sprint(b), To: fmt.Sprint(c), Kind: "pivots_to"},  // kind required
		{From: fmt.Sprint(c), To: fmt.Sprint(a)},                     // missed (no proposal)
		{From: "ARTEX-F-999999", To: fmt.Sprint(a), Kind: "enables"}, // unresolvable → skipped
	}

	score, err := d.ScoreChainProposals(proposals, truth)
	if err != nil {
		t.Fatal(err)
	}
	if score.Proposed != 3 {
		t.Errorf("proposed = %d, want 3 (self + unknown dropped)", score.Proposed)
	}
	if score.GroundTruth != 3 {
		t.Errorf("ground_truth = %d, want 3 (unresolvable edge skipped)", score.GroundTruth)
	}
	if score.TruePositives != 2 || score.FalseNegatives != 1 || score.FalsePositives != 1 {
		t.Errorf("tp/fp/fn = %d/%d/%d, want 2/1/1", score.TruePositives, score.FalsePositives, score.FalseNegatives)
	}
	if score.Precision != 2.0/3 || score.Recall != 2.0/3 {
		t.Errorf("P/R = %.3f/%.3f, want 0.667/0.667", score.Precision, score.Recall)
	}
}
