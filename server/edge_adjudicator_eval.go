package server

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Evidence-grounded edge adjudicator (Phase D): the backend-comparison eval endpoint.
// Mirrors evalLLMChains — the chain reasoner's eval — one level up: where that grades
// which model PROPOSES the best chains, this grades which model JUDGES an asserted edge
// most accurately against the engagement's own proof.

// edgeAdjEvalRequest grades one or more configured backends against operator-labeled
// edges. GroundTruth labels each edge (by finding_links id) with the verdict the operator
// knows is right; ProfileIDs names the backends to compare (empty = the active provider
// once). There is no limit — the candidate set IS the labeled set, graded in full every
// run.
type edgeAdjEvalRequest struct {
	GroundTruth []db.GroundTruthVerdict `json:"ground_truth"`
	ProfileIDs  []int64                 `json:"profile_ids"`
}

// edgeAdjEvalResult is one backend's outcome: its model, how many verdicts it produced,
// how many labeled edges it could not assemble proof for (failed), the last stop reason,
// and the grade — or an error string when that backend could not run at all, so one bad
// backend never sinks the comparison.
type edgeAdjEvalResult struct {
	ProfileID  int64                `json:"profile_id"`
	Model      string               `json:"model,omitempty"`
	Proposed   int                  `json:"proposed"`
	Failed     int                  `json:"failed,omitempty"`
	StopReason string               `json:"stop_reason,omitempty"`
	Score      *db.EdgeAdjEvalScore `json:"score,omitempty"`
	Error      string               `json:"error,omitempty"`
}

// evalEdgeAdjudicator scores LLM backends against operator-labeled edge verdicts WITHOUT
// writing to the graph. For each backend it re-adjudicates the labeled edges dry — the
// same proof assembly, prompt, and parse the live pass runs, via s.runEdgeAdjudicator,
// but SaveEdgeAdjudications is never called — and grades the verdicts (accuracy, per-class
// precision/recall) with db.ScoreEdgeAdjudications. The labeled edges are loaded by id
// regardless of whether they were already adjudicated in production, so the eval grades a
// fixed set every run. profile_ids selects the backends to compare; an empty list grades
// the active provider. Results are returned best-accuracy first. Read-only and
// operator-triggered; like the chain-reasoner eval it is NOT gated on the feature flag —
// it is the tool an operator uses to decide whether the judge is good enough to turn on.
func (s *Server) evalEdgeAdjudicator(w http.ResponseWriter, r *http.Request) {
	var req edgeAdjEvalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	if len(req.GroundTruth) == 0 {
		writeErr(w, 400, "ground_truth is required")
		return
	}

	ids := make([]int64, 0, len(req.GroundTruth))
	for _, g := range req.GroundTruth {
		if g.LinkID > 0 {
			ids = append(ids, g.LinkID)
		}
	}
	cands, err := s.m.pg.EdgeAdjudicationCandidatesByLinkIDs(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(cands) == 0 {
		writeJSON(w, 200, map[string]any{
			"candidates":   0,
			"ground_truth": len(req.GroundTruth),
			"results":      []edgeAdjEvalResult{},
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

	results := make([]edgeAdjEvalResult, 0, len(backends))
	for _, b := range backends {
		res := edgeAdjEvalResult{ProfileID: b.id}
		if !b.ok {
			res.Error = "no provider for profile"
			results = append(results, res)
			continue
		}
		res.Model = b.cfg.Model
		verdicts, stop, failed := s.runEdgeAdjudicator(r.Context(), b.prov, b.cfg, cands)
		res.StopReason = stop
		res.Proposed = len(verdicts)
		res.Failed = failed
		score := db.ScoreEdgeAdjudications(verdicts, req.GroundTruth)
		res.Score = &score
		results = append(results, res)
	}

	// Best first: higher accuracy, then the one that ruled on more edges.
	sort.SliceStable(results, func(i, j int) bool {
		ai, aj := edgeAdjAccuracy(results[i]), edgeAdjAccuracy(results[j])
		if ai != aj {
			return ai > aj
		}
		return edgeAdjGraded(results[i]) > edgeAdjGraded(results[j])
	})

	writeJSON(w, 200, map[string]any{
		"candidates":   len(cands),
		"ground_truth": len(req.GroundTruth),
		"results":      results,
	})
}

// edgeAdjAccuracy is the primary sort key: a result's accuracy, or -1 when it could not be
// graded (an error), so failed backends sort last.
func edgeAdjAccuracy(r edgeAdjEvalResult) float64 {
	if r.Score == nil {
		return -1
	}
	return r.Score.Accuracy
}

// edgeAdjGraded is the tie-break: how many labeled edges the backend actually ruled on.
func edgeAdjGraded(r edgeAdjEvalResult) int {
	if r.Score == nil {
		return -1
	}
	return r.Score.Graded
}
