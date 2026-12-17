package agent

import (
	"context"
	"testing"
)

// stubCorpusAdvisor records its inputs and returns a canned verdict.
type stubCorpusAdvisor struct {
	rel      CorpusRelevance
	err      error
	calls    int
	gotFocus string
	gotCands []CorpusCandidate
}

func (s *stubCorpusAdvisor) MostRelevant(_ context.Context, focus string, cands []CorpusCandidate) (CorpusRelevance, error) {
	s.calls++
	s.gotFocus = focus
	s.gotCands = cands
	return s.rel, s.err
}

func corpusItems() []corpusBriefItem {
	return []corpusBriefItem{
		{FindingID: 98, Class: "sqli", Severity: "high", Status: "confirmed", Summary: "SQLi on /api/login"},
		{FindingID: 102, Class: "idor", Severity: "medium", Status: "confirmed", Summary: "IDOR on /api/orders"},
	}
}

func TestPositiveIDs(t *testing.T) {
	got := positiveIDs([]int64{3, 0, 3, -1, 5, 3})
	want := []int64{3, 5}
	if len(got) != len(want) {
		t.Fatalf("positiveIDs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("positiveIDs = %v, want %v", got, want)
		}
	}
	if positiveIDs(nil) != nil {
		t.Error("positiveIDs(nil) should be nil")
	}
	if positiveIDs([]int64{0, -2}) != nil {
		t.Error("all-invalid should be nil")
	}
}

func TestAdviseMostRelevantPicks(t *testing.T) {
	adv := &stubCorpusAdvisor{rel: CorpusRelevance{FindingID: 98, Confidence: 0.84}}
	ts := &ToolSet{corpusAdvisor: adv}

	got := ts.adviseMostRelevant(context.Background(), "test the login flow", corpusItems())
	if got == nil {
		t.Fatal("want advice, got nil")
	}
	if got.MostRelevantFindingID != 98 || got.Confidence != 0.84 || got.BelowThreshold {
		t.Fatalf("advice = %+v, want finding 98 @0.84 above threshold", got)
	}
	// The advisor was handed the focus and every candidate finding id.
	if adv.gotFocus != "test the login flow" {
		t.Errorf("advisor focus = %q", adv.gotFocus)
	}
	if len(adv.gotCands) != 2 || adv.gotCands[0].FindingID != 98 || adv.gotCands[1].FindingID != 102 {
		t.Errorf("advisor candidates = %+v", adv.gotCands)
	}
}

func TestAdviseMostRelevantBelowThreshold(t *testing.T) {
	adv := &stubCorpusAdvisor{rel: CorpusRelevance{FindingID: 102, Confidence: 0.3}}
	ts := &ToolSet{corpusAdvisor: adv}

	got := ts.adviseMostRelevant(context.Background(), "focus", corpusItems())
	if got == nil || got.MostRelevantFindingID != 102 || !got.BelowThreshold {
		t.Fatalf("advice = %+v, want 102 flagged below threshold", got)
	}
}

func TestAdviseMostRelevantSkips(t *testing.T) {
	items := corpusItems()
	cases := []struct {
		name string
		ts   *ToolSet
		foc  string
		adv  *stubCorpusAdvisor
	}{
		{"no advisor", &ToolSet{}, "focus", nil},
		{"empty focus", nil, "", &stubCorpusAdvisor{rel: CorpusRelevance{FindingID: 98}}},
		{"advisor error", nil, "focus", &stubCorpusAdvisor{err: context.Canceled}},
		{"advisor none", nil, "focus", &stubCorpusAdvisor{rel: CorpusRelevance{FindingID: 0, Confidence: 0.9}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := tc.ts
			if ts == nil {
				ts = &ToolSet{corpusAdvisor: tc.adv}
			}
			if got := ts.adviseMostRelevant(context.Background(), tc.foc, items); got != nil {
				t.Errorf("want nil advice, got %+v", got)
			}
		})
	}
}

func TestAdviseMostRelevantNoItems(t *testing.T) {
	adv := &stubCorpusAdvisor{rel: CorpusRelevance{FindingID: 98, Confidence: 0.9}}
	ts := &ToolSet{corpusAdvisor: adv}
	if got := ts.adviseMostRelevant(context.Background(), "focus", nil); got != nil {
		t.Errorf("no items: want nil, got %+v", got)
	}
	if adv.calls != 0 {
		t.Error("advisor must not be called with no items")
	}
}
