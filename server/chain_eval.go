package server

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// chainEvalRequest grades one or more configured LLM backends against a set of
// operator-supplied ground-truth chain edges. ProfileIDs names the backends to compare
// (empty = the active provider once); Limit caps the candidate digest as /infer-llm's
// limit does.
type chainEvalRequest struct {
	GroundTruth []db.GroundTruthEdge `json:"ground_truth"`
	ProfileIDs  []int64              `json:"profile_ids"`
	Limit       int                  `json:"limit"`
}

// chainEvalResult is one backend's outcome: its model, how many edges it proposed, the
// grade against ground truth, and the stop reason — or an error string when that
// backend could not be run (no provider for the profile, a provider error, a scoring
// error), so one bad backend never sinks the whole comparison.
type chainEvalResult struct {
	ProfileID  int64              `json:"profile_id"`
	Model      string             `json:"model,omitempty"`
	Proposed   int                `json:"proposed"`
	StopReason string             `json:"stop_reason,omitempty"`
	Score      *db.ChainEvalScore `json:"score,omitempty"`
	Error      string             `json:"error,omitempty"`
}

// evalLLMChains scores LLM backends against operator-supplied ground-truth chain edges
// WITHOUT writing to the graph. For each backend it runs the reasoner dry — the same
// candidate digest, prompt, and parse as /infer-llm, via s.runChainReasoner — and grades
// the proposals (precision/recall/F1) against the ground truth with
// db.ScoreChainProposals. profile_ids selects the backends to compare so an operator can
// see which model is actually more capable on their own data; an empty list grades the
// active provider. Results are returned best-F1 first. Read-only; operator-triggered.
func (s *Server) evalLLMChains(w http.ResponseWriter, r *http.Request) {
	var req chainEvalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	if len(req.GroundTruth) == 0 {
		writeErr(w, 400, "ground_truth is required")
		return
	}

	cands, err := s.m.pg.ChainReasonCandidates(req.Limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(cands) < 2 {
		writeJSON(w, 200, map[string]any{
			"candidates":   len(cands),
			"ground_truth": len(req.GroundTruth),
			"results":      []chainEvalResult{},
		})
		return
	}

	// The backends to compare: the named profiles, or the active provider once.
	type backend struct {
		id   int64
		prov llm.Provider
		cfg  agent.Config
		ok   bool
	}
	var backends []backend
	if len(req.ProfileIDs) > 0 {
		for _, id := range req.ProfileIDs {
			prov, cfg, ok := s.providerForProfile(id)
			backends = append(backends, backend{id: id, prov: prov, cfg: cfg, ok: ok})
		}
	} else {
		prov, cfg, ok := s.globalProvider()
		if !ok {
			writeErr(w, 400, "no LLM provider configured")
			return
		}
		backends = append(backends, backend{prov: prov, cfg: cfg, ok: true})
	}

	results := make([]chainEvalResult, 0, len(backends))
	for _, b := range backends {
		res := chainEvalResult{ProfileID: b.id}
		if !b.ok {
			res.Error = "no provider for profile"
			results = append(results, res)
			continue
		}
		res.Model = b.cfg.Model
		proposals, stop, err := s.runChainReasoner(b.prov, b.cfg, cands)
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		res.StopReason = stop
		res.Proposed = len(proposals)
		score, err := s.m.pg.ScoreChainProposals(proposals, req.GroundTruth)
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		res.Score = &score
		results = append(results, res)
	}

	// Best first: higher F1, then the one that was actually gradable.
	sort.SliceStable(results, func(i, j int) bool {
		return evalF1(results[i]) > evalF1(results[j])
	})

	writeJSON(w, 200, map[string]any{
		"candidates":   len(cands),
		"ground_truth": len(req.GroundTruth),
		"results":      results,
	})
}

// evalF1 is the sort key: a result's F1, or -1 when it could not be graded (an error),
// so failed backends sort last.
func evalF1(r chainEvalResult) float64 {
	if r.Score == nil {
		return -1
	}
	return r.Score.F1
}
