package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// chainRetestOrder enqueues deepest source first, then nearer sources, then the leaf,
// de-duplicated.
func TestChainRetestOrder(t *testing.T) {
	chain := []db.CredentialChainNode{
		{FindingID: 10, Depth: 1},
		{FindingID: 20, Depth: 2},
		{FindingID: 30, Depth: 3},
	}
	got := chainRetestOrder(chain, 5)
	want := []int64{30, 20, 10, 5}
	if len(got) != len(want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
	// No chain → just the leaf.
	if solo := chainRetestOrder(nil, 7); len(solo) != 1 || solo[0] != 7 {
		t.Fatalf("empty-chain order = %v, want [7]", solo)
	}
}

// The retest-chain action validates the request before touching the database: a bad id,
// malformed JSON and over-long notes are client errors; a well-formed request then
// reaches the DB guard (503 with no DB).
func TestRetestChainValidation(t *testing.T) {
	s := &Server{m: &Manager{}}
	cases := []struct {
		name string
		id   int64
		body string
		want int
	}{
		{"bad id", 0, `{}`, http.StatusBadRequest},
		{"bad json", 1, `{`, http.StatusBadRequest},
		{"notes too long", 1, `{"notes":"` + strings.Repeat("x", 4001) + `"}`, http.StatusBadRequest},
		{"valid request, no DB", 1, `{}`, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := retestRequest(s.retestChain, http.MethodPost, tc.id, tc.body)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

// End to end: the action resolves the credential-source chain, enqueues a retest for the
// source first and the finding itself as a tracked batch, and surfaces the finding's
// same-class dependents as (un-enqueued) suggestions.
func TestRetestChainEnqueuesSourceFirst(t *testing.T) {
	s, leaf := newRetestServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})
	pg := s.m.pg

	mk := func(vulnclass, name string) int64 {
		id, err := pg.AddFinding(0, 0, vulnclass, name, "high", "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		t.Cleanup(func() {
			_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
			_, _ = pg.DeleteFinding(id)
		})
		return id
	}

	source := mk("working credential", "leaked signing key")
	dependent := mk("idor", "downstream reuse")

	// source --(typed credential)--> leaf : the chain the action walks up.
	srcLeaf, err := pg.AddFindingLink(source, &leaf, nil, db.FindingLinkEnables, db.FindingLinkSourceInferredLLM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertLinkCredential(srcLeaf, "jwt:rs256", "leaf reuses source's jwt"); err != nil {
		t.Fatal(err)
	}
	// leaf --(typed credential)--> dependent : the "down" suggestion.
	leafDep, err := pg.AddFindingLink(leaf, &dependent, nil, db.FindingLinkEnables, db.FindingLinkSourceInferredLLM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertLinkCredential(leafDep, "jwt:rs256", "dependent reuses leaf's token"); err != nil {
		t.Fatal(err)
	}

	w := retestRequest(s.retestChain, http.MethodPost, leaf, `{}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var body struct {
		FindingID  int64 `json:"finding_id"`
		ChainDepth int   `json:"chain_depth"`
		Started    int   `json:"started"`
		BatchID    int64 `json:"batch_id"`
		Results    []struct {
			FindingID int64  `json:"finding_id"`
			Outcome   string `json:"outcome"`
		} `json:"results"`
		SuggestedDependents []struct {
			FindingID int64 `json:"finding_id"`
		} `json:"suggested_dependents"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.ChainDepth != 1 {
		t.Errorf("chain_depth = %d, want 1", body.ChainDepth)
	}
	if len(body.Results) != 2 || body.Results[0].FindingID != source || body.Results[1].FindingID != leaf {
		t.Fatalf("results = %+v, want [source=%d, leaf=%d] in that order", body.Results, source, leaf)
	}
	if body.Started != 2 || body.BatchID == 0 {
		t.Errorf("started=%d batch_id=%d, want 2 started and a batch", body.Started, body.BatchID)
	}
	if len(body.SuggestedDependents) != 1 || body.SuggestedDependents[0].FindingID != dependent {
		t.Fatalf("suggested_dependents = %+v, want [dependent=%d]", body.SuggestedDependents, dependent)
	}
}
