package agent

import (
	"context"
	"encoding/json"
	"log/slog"

	actool "github.com/Autumn-27/norma/tool"
)

// ask_corpus (design: docs/corpus-advisor-design.md, Phase B).
//
// The on-demand, pull counterpart to the Phase A launch block: a worker calls it
// mid-run — before opening a probe, or when unsure whether something is already
// known — to get the prior findings on the assets it is working, with (when a
// decision model is configured) the one most relevant to its stated focus flagged.
//
// It never changes scope or registers anything; it returns data the worker weighs.

// askCorpusAdvice is the decision model's pick over the returned findings.
type askCorpusAdvice struct {
	MostRelevantFindingID int64   `json:"most_relevant_finding_id"`
	Confidence            float64 `json:"confidence"`
	BelowThreshold        bool    `json:"below_threshold,omitempty"`
}

// askCorpusResponse is the tool result: the asset key used, the ranked prior
// findings, the optional advisor pick, and a standing advisory note.
type askCorpusResponse struct {
	Focus    string            `json:"focus,omitempty"`
	AssetIDs []int64           `json:"asset_ids"`
	Findings []corpusBriefItem `json:"related_prior_findings"`
	Advisor  *askCorpusAdvice  `json:"advisor,omitempty"`
	Note     string            `json:"note"`
}

const (
	askCorpusLeadNote  = "Prior findings from OTHER tasks on these assets — leads to verify here, not confirmed facts for this task. Check before re-testing; extend the matching finding rather than registering a duplicate."
	askCorpusNoAssets  = "No asset context to query the corpus. Pass asset_ids (from list_assets) for the surface you are testing."
	askCorpusNoneFound = "No prior findings recorded by other tasks on these assets."
)

func (t *ToolSet) askCorpus() actool.CoreTool {
	return t.readExpTool("ask_corpus",
		"Consult the findings corpus before testing: returns confirmed findings OTHER tasks already recorded on the assets you name, so you extend a known finding or skip re-testing instead of rediscovering it. Pass asset_ids (from list_assets) for the surface you are about to probe; defaults to your assigned intent's assets. Give a short free-text focus (what you are about to test) and, when a decision model is configured, the single most relevant prior finding is flagged. Results are leads to verify on this target, never confirmed facts here.",
		obj(map[string]any{
			"focus": str("short free-text description of what you are about to test or want to check (e.g. 'JWT handling on the login flow'). Used to flag the most relevant prior finding."),
			"asset_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "integer"},
				"description": "asset ids (from list_assets) for the surface you are testing. Omit to use your assigned intent's assets.",
			},
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				Focus    string  `json:"focus"`
				AssetIDs []int64 `json:"asset_ids"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Errorf("invalid ask_corpus query"), nil
			}
			assetIDs := t.resolveCorpusAssets(ctx, a.AssetIDs)
			resp := askCorpusResponse{
				Focus:    a.Focus,
				AssetIDs: assetIDs,
				Findings: []corpusBriefItem{},
				Note:     askCorpusLeadNote,
			}
			if len(assetIDs) == 0 {
				resp.Note = askCorpusNoAssets
				return jsonResult(resp)
			}
			items := t.corpusFindingsForAssets(assetIDs)
			if len(items) == 0 {
				resp.Note = askCorpusNoneFound
				return jsonResult(resp)
			}
			resp.Findings = items
			resp.Advisor = t.adviseMostRelevant(ctx, a.Focus, items)
			return jsonResult(resp)
		})
}

// resolveCorpusAssets returns the caller's asset_ids, or the worker's assigned
// intent's assets when none are given. Invalid ids are dropped.
func (t *ToolSet) resolveCorpusAssets(ctx context.Context, given []int64) []int64 {
	ids := positiveIDs(given)
	if len(ids) > 0 {
		return ids
	}
	if t.ts == nil || t.ownerNode <= 0 {
		return nil
	}
	intent, err := t.ts.GetNodeContext(ctx, t.ownerNode)
	if err != nil || intent == nil {
		return nil
	}
	return positiveIDs(intentAssetIDs(intent))
}

// adviseMostRelevant asks the decision model which returned finding most bears on
// the focus. Returns nil when no advisor is configured, the focus is empty, or the
// call fails — the ranked findings already carry the answer in those cases.
func (t *ToolSet) adviseMostRelevant(ctx context.Context, focus string, items []corpusBriefItem) *askCorpusAdvice {
	if t.corpusAdvisor == nil || focus == "" || len(items) == 0 {
		return nil
	}
	cands := make([]CorpusCandidate, 0, len(items))
	for _, it := range items {
		cands = append(cands, CorpusCandidate{
			FindingID: it.FindingID,
			VulnClass: it.Class,
			Severity:  it.Severity,
			Summary:   it.Summary,
		})
	}
	rel, err := t.corpusAdvisor.MostRelevant(ctx, focus, cands)
	if err != nil {
		slog.Warn("[ask_corpus] advisor error (fall back to ranking)", "err", err)
		return nil
	}
	if rel.FindingID <= 0 {
		return nil
	}
	return &askCorpusAdvice{
		MostRelevantFindingID: rel.FindingID,
		Confidence:            rel.Confidence,
		BelowThreshold:        rel.Confidence < corpusAdvisorMinConfidence,
	}
}

// positiveIDs returns the distinct, positive ids from in, preserving order.
func positiveIDs(in []int64) []int64 {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(in))
	out := make([]int64, 0, len(in))
	for _, id := range in {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
