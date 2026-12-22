package server

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// clusterFindings runs the root-cause clusterer over the confirmed findings corpus. It
// builds a candidate digest (db.ClusterCandidates — verified, open findings, optionally
// scoped to one company), asks the configured LLM to collapse them into root-cause
// families, and persists the proposals (db.SaveClusters) as 'proposed' clusters an
// operator can confirm or dismiss. One cluster per finding; findings the model leaves out
// stay unclustered.
//
// The adjudicated finding graph feeds in as a hint: edges a judge CONFIRMED (edge
// adjudicator) between two candidates are passed to the prompt as co-cluster signals.
// When the graph is un-adjudicated this section is simply empty, so the pass degrades to
// evidence-only clustering.
//
// Operator-triggered and re-runnable (SaveClusters is idempotent and never re-clusters a
// finding already in a live cluster). Gated on the default-off root_cause_clustering
// setting. Optional query params: company_id (scope to one company; <=0 = instance-wide),
// limit (candidate cap) and profile_id (run a specific backend, so models can be
// compared). Returns {created, members, proposed, candidates, company_id, model,
// stop_reason}.
func (s *Server) clusterFindings(w http.ResponseWriter, r *http.Request) {
	if !s.m.RootCauseClusteringEnabled() {
		writeErr(w, 403, "root-cause clustering is disabled")
		return
	}
	companyID, _ := strconv.ParseInt(r.URL.Query().Get("company_id"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	cands, err := s.m.pg.ClusterCandidates(companyID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(cands) < 2 {
		writeJSON(w, 200, map[string]any{"created": 0, "members": 0, "proposed": 0, "candidates": len(cands), "company_id": companyID})
		return
	}

	// Pick the backend: a specific profile when asked (for comparing models), else the
	// active/default provider. Both are rate-limited and recorder-wrapped.
	var (
		prov llm.Provider
		cfg  agent.Config
		ok   bool
	)
	if pid := r.URL.Query().Get("profile_id"); pid != "" {
		id, convErr := strconv.ParseInt(pid, 10, 64)
		if convErr != nil {
			writeErr(w, 400, "invalid profile_id")
			return
		}
		prov, cfg, ok = s.providerForProfile(id)
	} else {
		prov, cfg, ok = s.globalProvider()
	}
	if !ok {
		writeErr(w, 400, "no LLM provider configured")
		return
	}

	confirmed := s.confirmedPairsAmong(cands)
	parsed, stop, err := s.runFindingClusterer(prov, cfg, cands, confirmed)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	resolved, err := s.m.pg.ResolveClusterProposals(parsed, cfg.Model)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	created, members, err := s.m.pg.SaveClusters(companyID, resolved)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"created":     created,
		"members":     members,
		"proposed":    len(parsed),
		"candidates":  len(cands),
		"company_id":  companyID,
		"model":       cfg.Model,
		"stop_reason": stop,
	})
}

// confirmedPairsAmong returns the confirmed-edge hints for one candidate set: every
// finding→finding edge the adjudicator CONFIRMED whose both endpoints are in the set,
// named by ref code. Un-adjudicated and refuted/revised edges are ignored — only a
// positive judgment is a co-cluster signal. Returns nil (no hint section) when the graph
// carries no confirmed edges among these candidates, which is the un-adjudicated default.
func (s *Server) confirmedPairsAmong(cands []db.ClusterCandidate) [][2]string {
	refByID := make(map[int64]string, len(cands))
	for _, c := range cands {
		refByID[c.ID] = c.RefCode
	}
	edges, err := s.m.pg.EffectiveFindingLinks()
	if err != nil {
		return nil
	}
	var pairs [][2]string
	for _, e := range edges {
		if !e.Adjudicated || e.Verdict != db.EdgeVerdictConfirmed || e.ToFindingID == nil {
			continue
		}
		from, okF := refByID[e.FromFindingID]
		to, okT := refByID[*e.ToFindingID]
		if okF && okT && from != "" && to != "" {
			pairs = append(pairs, [2]string{from, to})
		}
	}
	return pairs
}

// runFindingClusterer performs one clusterer round trip against a chosen backend: it
// builds the prompt from the candidate digest plus confirmed-edge hints, calls the
// provider with the shared reasoner timeout, and parses the reply into cluster proposals.
// It does NOT persist or resolve refs — the caller resolves (ResolveClusterProposals) and
// saves (SaveClusters). Extracting it mirrors runChainReasoner and lets a future eval run
// many backends dry over the same corpus.
// clusterLLMMaxTokens is the output budget for the clustering LLM calls (the clusterer and
// the synthesizer). The configured models are reasoning models whose thinking counts against
// this budget, and a corpus digest needs roughly ~900 reasoning tokens PER FINDING before the
// JSON answer. At the old 4096 cap the reasoning consumed the entire budget and the answer was
// never emitted (empty text, stop_reason "max_tokens"), so a pass produced zero clusters.
// 32768 fits the reasoning plus the final array for a default-capped batch (see
// defaultClusterCandidates) with headroom; a caller digesting a larger explicit batch can
// raise the per-profile MaxTokens beyond this.
const clusterLLMMaxTokens = 32768

func (s *Server) runFindingClusterer(prov llm.Provider, cfg agent.Config, cands []db.ClusterCandidate, confirmedPairs [][2]string) ([]db.ParsedCluster, string, error) {
	system, user := db.BuildClusterPrompt(cands, confirmedPairs)
	maxTok := cfg.MaxTokens
	if maxTok <= 0 {
		maxTok = clusterLLMMaxTokens
	}
	ctx, cancel := context.WithTimeout(s.ctx, chainReasonTimeout)
	defer cancel()
	msg, stop, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{system},
		Messages:  []llm.Message{llm.UserText(user)},
		MaxTokens: maxTok,
	})
	if err != nil {
		return nil, "", err
	}
	proposals, err := db.ParseClusterProposals(msg.Text())
	if err != nil {
		return nil, stop, err
	}
	return proposals, stop, nil
}
