package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// chainReasonTimeout bounds one reasoner round trip, matching the side-question
// runner's budget — a single large-context completion, not an agent loop.
const chainReasonTimeout = 120 * time.Second

// inferLLMChains runs the LLM chain reasoner over the active findings. It builds a
// digest (db.ChainReasonCandidates), asks the configured LLM to propose attack-path
// edges across findings the deterministic DAG/lateral passes cannot connect
// (semantic chains: a leaked token used by an RCE elsewhere, an SSRF into an
// internal service), and persists the credible ones as source='inferred_llm' links
// — which flow into the chain-risk uplift like any other edge, but stay marked as
// model hypotheses an operator can confirm or dismiss.
//
// Operator-triggered and re-runnable; SaveLLMChainLinks is idempotent and never
// overwrites an asserted link. Optional query params: limit (candidate cap) and
// profile_id (run a specific configured backend, so models can be compared).
// Returns {created, considered, proposed, candidates, model, stop_reason}.
func (s *Server) inferLLMChains(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	cands, err := s.m.pg.ChainReasonCandidates(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(cands) < 2 {
		writeJSON(w, 200, map[string]any{"created": 0, "considered": 0, "proposed": 0, "candidates": len(cands)})
		return
	}

	// Pick the backend: a specific profile when asked (for comparing models), else
	// the active/default provider. Both are rate-limited and recorder-wrapped.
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

	proposals, stop, err := s.runChainReasoner(prov, cfg, cands)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	created, considered, err := s.m.pg.SaveLLMChainLinks(proposals)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"created":     created,
		"considered":  considered,
		"proposed":    len(proposals),
		"candidates":  len(cands),
		"model":       cfg.Model,
		"stop_reason": stop,
	})
}

// runChainReasoner performs one reasoner round trip against a chosen backend: it builds
// the prompt from the candidate digest, calls the provider with a bounded timeout, and
// parses the reply into proposals. It does NOT persist — callers decide what to do with
// the proposals (inferLLMChains saves them as links; the eval handler scores them
// without writing). Extracting it lets both share one prompt/parse path and lets the
// eval run many backends dry over the same candidates.
func (s *Server) runChainReasoner(prov llm.Provider, cfg agent.Config, cands []db.ChainCandidate) ([]db.ChainProposal, string, error) {
	system, user := db.BuildChainReasonPrompt(cands)
	maxTok := cfg.MaxTokens
	if maxTok <= 0 {
		maxTok = 4096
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
	proposals, err := db.ParseChainProposals(msg.Text())
	if err != nil {
		return nil, stop, err
	}
	return proposals, stop, nil
}
