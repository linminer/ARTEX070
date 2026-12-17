package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Corpus advisor (design: docs/corpus-advisor-design.md, Phase B).
//
// The on-demand judgment layer over the Phase A retrieval. A worker calls ask_corpus
// when it wants a view on what it is about to test: the deterministic retrieval
// (corpusFindingsForAssets) returns the relevant prior findings, and — when a
// decision model is configured — the advisor picks which one most directly bears on
// the worker's free-text focus. It reuses the same closed-list systemone contract as
// triage: a choice over {none} ∪ {finding ids}, probabilities, no generated text.
//
// Advisory by construction: no advisor, or any error, falls back to returning the
// deterministically ranked slice. It can point; it can never add goals, targets, or
// scope, and it never suppresses or registers anything.

// corpusAdvisorMinConfidence is the floor below which the advisor's pick is reported
// but not highlighted — the worker still sees the ranked slice and decides.
const corpusAdvisorMinConfidence = 0.5

// corpusAdvisorMaxCandidates bounds the choice list sent to the decision model,
// matching the retrieval cap so a wide corpus never widens the question.
const corpusAdvisorMaxCandidates = corpusBriefCap

// CorpusCandidate is a prior finding offered to the advisor.
type CorpusCandidate struct {
	FindingID int64
	VulnClass string
	Severity  string
	Summary   string
}

// CorpusRelevance names the single most relevant prior finding (FindingID == 0 means
// "none clearly relevant").
type CorpusRelevance struct {
	FindingID  int64
	Confidence float64
}

// CorpusAdvisor answers "which prior finding most bears on this focus?" over the
// retrieved slice. Advisory: callers fall back to deterministic ranking on error.
type CorpusAdvisor interface {
	MostRelevant(ctx context.Context, focus string, candidates []CorpusCandidate) (CorpusRelevance, error)
}

// SetCorpusAdvisor installs (or, with nil, removes) the advisory corpus client.
func (t *ToolSet) SetCorpusAdvisor(c CorpusAdvisor) { t.corpusAdvisor = c }

// MostRelevant asks the decision model which prior finding, if any, most directly
// bears on what the worker is about to test. *SystemOneClient therefore satisfies
// both TriageClient and CorpusAdvisor, so a server that already wires a triage
// client gets the corpus advisor for free (see the worker launch wiring).
func (c *SystemOneClient) MostRelevant(ctx context.Context, focus string, candidates []CorpusCandidate) (CorpusRelevance, error) {
	if strings.TrimSpace(c.BaseURL) == "" || strings.TrimSpace(c.Model) == "" {
		return CorpusRelevance{}, fmt.Errorf("corpus advisor: base_url and model are required")
	}
	focus = strings.TrimSpace(focus)
	if focus == "" || len(candidates) == 0 {
		return CorpusRelevance{}, nil
	}
	if len(candidates) > corpusAdvisorMaxCandidates {
		candidates = candidates[:corpusAdvisorMaxCandidates]
	}
	body, err := json.Marshal(map[string]any{
		"model": c.Model,
		"state": buildCorpusRelevanceState(focus, candidates),
		"questions": map[string]any{
			"most_relevant": map[string]any{
				"type":         "choice",
				"instructions": corpusRelevanceInstructions,
				"criteria":     corpusRelevanceCriteria(candidates),
			},
		},
	})
	if err != nil {
		return CorpusRelevance{}, err
	}
	url := strings.TrimRight(c.BaseURL, "/") + "/systemone"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return CorpusRelevance{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return CorpusRelevance{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return CorpusRelevance{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return CorpusRelevance{}, fmt.Errorf("corpus advisor: status %d: %s", resp.StatusCode, triageFirstLine(raw))
	}
	ids := make(map[int64]bool, len(candidates))
	for _, cand := range candidates {
		ids[cand.FindingID] = true
	}
	return parseCorpusRelevance(raw, ids)
}

const corpusRelevanceInstructions = "The WORKER is about to test the FOCUS below. Decide which single PRIOR FINDING, if any, " +
	"is the most useful for the worker to consult first — because the focus would re-test it, chain off it, or is the same surface. " +
	"Answer 'none' when no prior finding clearly bears on the focus."

// buildCorpusRelevanceState renders the question state: the worker's focus, then the
// prior findings in the order given (already relevance-ranked by the caller).
func buildCorpusRelevanceState(focus string, candidates []CorpusCandidate) string {
	var b strings.Builder
	fmt.Fprintf(&b, "FOCUS (what the worker is about to test)\n%s\n\nPRIOR FINDINGS\n",
		capText(focus, triageMaxSummaryChars))
	for _, e := range candidates {
		fmt.Fprintf(&b, "[%d] class=%s severity=%s | %s\n",
			e.FindingID, e.VulnClass, e.Severity, capText(e.Summary, triageMaxSummaryChars))
	}
	out := b.String()
	if len(out) > triageMaxStateChars {
		out = cutRunes(out, triageMaxStateChars)
	}
	return out
}

// corpusRelevanceCriteria builds the closed list: "none" plus one key per finding id.
func corpusRelevanceCriteria(candidates []CorpusCandidate) map[string]any {
	c := map[string]any{"none": "no prior finding clearly bears on the focus"}
	for _, e := range candidates {
		desc := strings.TrimSpace(e.Summary)
		if desc == "" {
			desc = strings.TrimSpace(e.VulnClass)
		}
		if desc == "" {
			desc = "prior finding"
		}
		c[strconv.FormatInt(e.FindingID, 10)] = desc
	}
	return c
}

// parseCorpusRelevance reads answers.most_relevant. A choice that is not one of the
// offered ids reads as "none": the model naming an unknown id must not mislead.
func parseCorpusRelevance(raw []byte, offeredIDs map[int64]bool) (CorpusRelevance, error) {
	var resp struct {
		Answers map[string]struct {
			Choice        string             `json:"choice"`
			Confidence    float64            `json:"confidence"`
			Probabilities map[string]float64 `json:"probabilities"`
		} `json:"answers"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return CorpusRelevance{}, fmt.Errorf("corpus advisor: bad answer json: %w", err)
	}
	a, ok := resp.Answers["most_relevant"]
	if !ok {
		return CorpusRelevance{}, fmt.Errorf("corpus advisor: answer has no most_relevant")
	}
	conf := a.Confidence
	if conf == 0 && a.Probabilities != nil {
		conf = a.Probabilities[a.Choice]
	}
	choice := strings.TrimSpace(a.Choice)
	if choice == "" || choice == "none" {
		return CorpusRelevance{Confidence: conf}, nil
	}
	id, err := strconv.ParseInt(choice, 10, 64)
	if err != nil || !offeredIDs[id] {
		return CorpusRelevance{Confidence: conf}, nil
	}
	return CorpusRelevance{FindingID: id, Confidence: conf}, nil
}
