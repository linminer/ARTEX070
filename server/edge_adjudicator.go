package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// edgeAdjudicationBatchDefault bounds one adjudication pass when the caller gives no
// limit. The judge makes one LLM call per edge (both endpoints' proof is too large to
// batch), so a pass is deliberately small and re-runnable; the backlog shrinks each
// run because an adjudicated edge drops out of the candidate set. Mirrors
// wafirBatchDefault.
const edgeAdjudicationBatchDefault = 25

// edgeAdjProofCap bounds each endpoint's proof digest embedded in the prompt. Two
// endpoints per edge, so this keeps one adjudication prompt bounded regardless of how
// large the captured bodies were; the detection question turns on the request shape and
// the response signal, not on megabytes of body.
const edgeAdjProofCap = 4096

// adjudicateEdges runs the evidence-grounded edge adjudicator over the heuristic
// finding→finding edges awaiting review. For each candidate it assembles both
// endpoints' proof traffic, asks the configured LLM whether A's proven outcome supplies
// a precondition B's proof consumed, and overlays the verdict (confirmed/refuted/
// revised) on the edge without mutating it. Downstream consumers read the effective
// graph (Phase C), so a refuted edge stops driving attack-path risk and the
// credential-dependency retest guard.
//
// Operator-triggered and re-runnable; SaveEdgeAdjudications is idempotent and an
// adjudicated edge is no longer a candidate. Gated on edge_adjudication_enabled.
// Optional query params: limit (candidate cap) and profile_id (a specific backend, so
// models can be compared). Returns {candidates, adjudicated, considered, confirmed,
// refuted, revised, failed, proposed, model, stop_reason}.
func (s *Server) adjudicateEdges(w http.ResponseWriter, r *http.Request) {
	if !s.m.EdgeAdjudicationEnabled() {
		writeErr(w, 403, "edge adjudication is disabled; enable edge_adjudication_enabled first")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = edgeAdjudicationBatchDefault
	}
	cands, err := s.m.pg.EdgeAdjudicationCandidates(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(cands) == 0 {
		writeJSON(w, 200, map[string]any{"candidates": 0, "adjudicated": 0, "considered": 0, "proposed": 0})
		return
	}

	// Pick the backend: a specific profile when asked (to compare models), else the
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

	verdicts, stop, failed := s.runEdgeAdjudicator(r.Context(), prov, cfg, cands)
	saved, considered, err := s.m.pg.SaveEdgeAdjudications(verdicts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var confirmed, refuted, revised int
	for _, v := range verdicts {
		switch v.Verdict {
		case db.EdgeVerdictConfirmed:
			confirmed++
		case db.EdgeVerdictRefuted:
			refuted++
		case db.EdgeVerdictRevised:
			revised++
		}
	}
	writeJSON(w, 200, map[string]any{
		"candidates":  len(cands),
		"adjudicated": saved,
		"considered":  considered,
		"confirmed":   confirmed,
		"refuted":     refuted,
		"revised":     revised,
		"failed":      failed,
		"proposed":    len(verdicts),
		"model":       cfg.Model,
		"stop_reason": stop,
	})
}

// runEdgeAdjudicator judges each candidate edge against a chosen backend: it assembles
// both endpoints' proof, builds the per-edge prompt, calls the provider with a bounded
// timeout, and parses the verdict — one LLM call per edge. It does NOT persist (callers
// decide: the handler saves the verdicts; a future eval could score them dry), mirroring
// runChainReasoner. An edge whose proof cannot be assembled, or whose call/parse fails,
// is counted in failed and skipped — never adjudicated on absent evidence. Each verdict
// is stamped with the known link id and the backend model. Returns the verdicts, the
// last stop reason, and the failed count.
func (s *Server) runEdgeAdjudicator(ctx context.Context, prov llm.Provider, cfg agent.Config, cands []db.EdgeAdjudicationCandidate) ([]db.EdgeVerdict, string, int) {
	maxTok := cfg.MaxTokens
	if maxTok <= 0 {
		maxTok = 4096
	}
	out := make([]db.EdgeVerdict, 0, len(cands))
	var lastStop string
	failed := 0
	for _, c := range cands {
		fromProof, ferr := s.buildEdgeProofDigest(ctx, c.From.FindingID)
		toProof, terr := s.buildEdgeProofDigest(ctx, c.To.FindingID)
		if ferr != nil || terr != nil {
			failed++ // cannot adjudicate without both proofs — leave the edge a candidate
			continue
		}
		system, user := db.BuildEdgeAdjudicationPrompt(c, fromProof, toProof)
		stop, verdicts, err := s.completeEdgeVerdict(ctx, prov, maxTok, system, user)
		if err != nil {
			failed++
			continue
		}
		if stop != "" {
			lastStop = stop
		}
		for _, v := range verdicts {
			v.FindingLinkID = c.LinkID
			v.Model = cfg.Model
			out = append(out, v)
		}
	}
	return out, lastStop, failed
}

// completeEdgeVerdict runs one bounded completion for a single edge and parses the
// reply. Pulled out so the per-call timeout context is cancelled each iteration (a
// defer in the loop would leak until the whole pass returned).
func (s *Server) completeEdgeVerdict(ctx context.Context, prov llm.Provider, maxTok int, system, user string) (string, []db.EdgeVerdict, error) {
	cctx, cancel := context.WithTimeout(ctx, chainReasonTimeout)
	defer cancel()
	msg, stop, _, err := prov.Complete(cctx, llm.CompletionRequest{
		System:    []string{system},
		Messages:  []llm.Message{llm.UserText(user)},
		MaxTokens: maxTok,
	})
	if err != nil {
		return "", nil, err
	}
	verdicts, err := db.ParseEdgeVerdicts(msg.Text())
	if err != nil {
		return stop, nil, err
	}
	return stop, verdicts, nil
}

// buildEdgeProofDigest assembles a compact, bounded text digest of a finding's proof
// traffic for the judge: the request line, redacted request headers (credentials and
// session stripped — this goes to an external LLM), a bounded request body when it is
// text, and the response status plus a bounded response body. It reads the same bound
// proof the verifier and WAFIR synthesis read (role "proof", falling back to
// "verification"). The whole digest is capped at edgeAdjProofCap so one prompt stays
// small across both endpoints. In redacted mode the request and response BODIES are
// omitted (they can carry the leaked/minted secret the finding proves and cannot be
// safely scrubbed) — the judge is told they were withheld and reasons on the rest.
func (s *Server) buildEdgeProofDigest(ctx context.Context, findingID int64) (string, error) {
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return "", err
	}
	if ft == nil {
		return "", fmt.Errorf("finding %d has no bound traffic", findingID)
	}
	var snap db.TrafficEvidenceSnapshot
	found := false
	for _, want := range []string{"proof", "verification"} {
		for _, b := range ft.Bindings {
			if b.Role == want {
				snap = b.Snapshot
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		return "", fmt.Errorf("finding %d has no proof or verification traffic bound", findingID)
	}
	if strings.TrimSpace(snap.URL) == "" {
		return "", fmt.Errorf("proof snapshot for finding %d has no URL", findingID)
	}

	method := strings.TrimSpace(snap.Method)
	if method == "" {
		method = http.MethodGet
	}
	// Demo-safety redaction: a proof RESPONSE body is often the leaked/minted secret
	// itself (that is what a credential-source finding proves), and a request body can
	// carry submitted credentials. Raw bodies "cannot be safely scrubbed" (the finding
	// export takes the same stance), so in redacted mode we omit both and tell the judge
	// they were withheld — it still adjudicates on the request line, redacted headers,
	// and the response status/shape. Outside redacted mode the bodies are included, as
	// the verifier/retester LLM paths already read proof traffic.
	includeBodies := !s.redactionEnabled()
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", method, snap.URL)
	for name, val := range redactProofHeaders(parseHeadHeaders(snap.ReqHead)) {
		fmt.Fprintf(&b, "%s: %s\n", name, val)
	}
	if includeBodies {
		if body := s.readProofRequestBody(snap); body != "" {
			fmt.Fprintf(&b, "\n%s\n", body)
		}
	} else if snap.ReqLen > 0 {
		b.WriteString("\n(request body omitted: redacted mode)\n")
	}
	fmt.Fprintf(&b, "\n--> HTTP %d\n", snap.Status)
	if !includeBodies {
		b.WriteString("(response body omitted: redacted mode)\n")
	} else if bb, err := readBoundResponse(s.evidenceStore(), snap); err == nil {
		switch {
		case bb.nonText:
			b.WriteString("(binary response body)\n")
		case strings.TrimSpace(bb.text) != "":
			b.WriteString(bb.text)
		}
	}

	out := b.String()
	if len(out) > edgeAdjProofCap {
		out = strings.TrimSpace(out[:edgeAdjProofCap]) + "\n…(truncated)"
	}
	return out, nil
}

// readProofRequestBody returns the proof request body as text, bounded to
// edgeAdjProofCap, or "" when there is none or it is binary. Credentials in the body
// are not stripped here (the detection often turns on the attack payload itself); the
// cap and the text-only check keep it a safe, small sample.
func (s *Server) readProofRequestBody(snap db.TrafficEvidenceSnapshot) string {
	if snap.ReqLen <= 0 {
		return ""
	}
	f, _, err := s.evidenceStore().OpenBody(snap, "request")
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, edgeAdjProofCap+1))
	if err != nil || len(raw) == 0 {
		return ""
	}
	if len(raw) > edgeAdjProofCap {
		raw = raw[:edgeAdjProofCap]
	}
	if !utf8.Valid(raw) {
		return "(binary request body)"
	}
	return strings.TrimSpace(string(raw))
}
