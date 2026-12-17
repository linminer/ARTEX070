package agent

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func corpusCandidates() []CorpusCandidate {
	return []CorpusCandidate{
		{FindingID: 98, VulnClass: "sqli", Severity: "high", Summary: "SQLi on /api/login?user"},
		{FindingID: 102, VulnClass: "idor", Severity: "medium", Summary: "IDOR on /api/orders/{id}"},
	}
}

func TestSystemOneClient_MostRelevant_PicksFinding(t *testing.T) {
	srv, got := newTriageServer(t, map[string]any{
		"most_relevant": map[string]any{"type": "choice", "choice": "98", "confidence": 0.84},
	}, http.StatusOK)
	c := &SystemOneClient{BaseURL: srv.URL + "/v1", APIKey: "testkey", Model: "decider"}

	rel, err := c.MostRelevant(context.Background(), "test JWT handling on the login flow", corpusCandidates())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel.FindingID != 98 || rel.Confidence != 0.84 {
		t.Fatalf("relevance = %+v, want finding 98 @0.84", rel)
	}
	// The question carries the focus and every candidate, and offers none + each id.
	state, _ := (*got)["state"].(string)
	if !strings.Contains(state, "FOCUS") || !strings.Contains(state, "login flow") || !strings.Contains(state, "[98]") {
		t.Fatalf("state missing focus/candidates:\n%s", state)
	}
	q := (*got)["questions"].(map[string]any)["most_relevant"].(map[string]any)
	if q["type"] != "choice" {
		t.Fatalf("question type = %v", q["type"])
	}
	crit := q["criteria"].(map[string]any)
	for _, k := range []string{"none", "98", "102"} {
		if _, ok := crit[k]; !ok {
			t.Fatalf("criteria misses %q: %v", k, crit)
		}
	}
}

func TestSystemOneClient_MostRelevant_None(t *testing.T) {
	srv, _ := newTriageServer(t, map[string]any{
		"most_relevant": map[string]any{"choice": "none", "confidence": 0.7},
	}, http.StatusOK)
	c := &SystemOneClient{BaseURL: srv.URL + "/v1", APIKey: "testkey", Model: "decider"}

	rel, err := c.MostRelevant(context.Background(), "focus", corpusCandidates())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel.FindingID != 0 {
		t.Fatalf("want none, got finding %d", rel.FindingID)
	}
}

// An id the question never offered must not be reported as relevant.
func TestSystemOneClient_MostRelevant_UnknownChoice(t *testing.T) {
	srv, _ := newTriageServer(t, map[string]any{
		"most_relevant": map[string]any{"choice": "777", "confidence": 0.99},
	}, http.StatusOK)
	c := &SystemOneClient{BaseURL: srv.URL + "/v1", APIKey: "testkey", Model: "decider"}

	rel, err := c.MostRelevant(context.Background(), "focus", corpusCandidates())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel.FindingID != 0 {
		t.Fatalf("unknown id must read as none, got %d", rel.FindingID)
	}
}

// No focus or no candidates must not hit the network at all.
func TestSystemOneClient_MostRelevant_NoCallWithoutInput(t *testing.T) {
	called := false
	srv, _ := newTriageServer(t, map[string]any{}, http.StatusOK)
	_ = srv
	c := &SystemOneClient{BaseURL: srv.URL + "/v1", APIKey: "testkey", Model: "decider",
		HTTP: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			called = true
			return nil, context.Canceled
		})}}

	if rel, err := c.MostRelevant(context.Background(), "   ", corpusCandidates()); err != nil || rel.FindingID != 0 {
		t.Fatalf("empty focus: rel=%+v err=%v", rel, err)
	}
	if rel, err := c.MostRelevant(context.Background(), "focus", nil); err != nil || rel.FindingID != 0 {
		t.Fatalf("no candidates: rel=%+v err=%v", rel, err)
	}
	if called {
		t.Fatal("advisor hit the network with no usable input")
	}
}

func TestSystemOneClient_MostRelevant_BadStatus(t *testing.T) {
	srv, _ := newTriageServer(t, nil, http.StatusInternalServerError)
	c := &SystemOneClient{BaseURL: srv.URL + "/v1", APIKey: "testkey", Model: "decider"}

	if _, err := c.MostRelevant(context.Background(), "focus", corpusCandidates()); err == nil {
		t.Fatal("want error on 500, got nil")
	}
}

func TestParseCorpusRelevance_ProbabilityFallback(t *testing.T) {
	raw := []byte(`{"answers":{"most_relevant":{"choice":"102","probabilities":{"102":0.73}}}}`)
	rel, err := parseCorpusRelevance(raw, map[int64]bool{98: true, 102: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel.FindingID != 102 || rel.Confidence != 0.73 {
		t.Fatalf("relevance = %+v, want 102 @0.73", rel)
	}
}

func TestBuildCorpusRelevanceState_Caps(t *testing.T) {
	long := strings.Repeat("x", triageMaxStateChars*2)
	cands := []CorpusCandidate{{FindingID: 1, VulnClass: "sqli", Severity: "high", Summary: long}}
	state := buildCorpusRelevanceState(long, cands)
	if len(state) > triageMaxStateChars {
		t.Fatalf("state len %d exceeds cap %d", len(state), triageMaxStateChars)
	}
}

// roundTripFunc adapts a function to http.RoundTripper for the no-network test.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
