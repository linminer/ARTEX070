package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wafir"
	"github.com/Autumn-27/norma/llm"
)

// wafirBatchDefault bounds how many findings the corpus generate pass processes when
// the caller gives no limit. Each finding is one LLM round trip, so the default is
// modest to keep the synchronous request's wall time bounded; raise it with ?limit.
const wafirBatchDefault = 25

// wafirRuleDTO is the API shape of a stored WAFIR rule: the denormalized projection
// plus the full signed document and its SecLang rendering (best-effort) for a
// consumer to view, copy or deploy.
type wafirRuleDTO struct {
	ID          string          `json:"id"`
	FindingID   int64           `json:"finding_id,string"`
	Class       string          `json:"class"`
	Status      string          `json:"status"`
	Validated   bool            `json:"validated"`
	TrafficHash string          `json:"traffic_hash"`
	Model       string          `json:"model,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	Document    json.RawMessage `json:"document"`
	SecLang     string          `json:"seclang,omitempty"`
}

func toWAFIRDTO(r db.WAFIRRule) wafirRuleDTO {
	dto := wafirRuleDTO{
		ID:          r.ID,
		FindingID:   r.FindingID,
		Class:       r.Class,
		Status:      r.Status,
		Validated:   r.Validated,
		TrafficHash: r.TrafficHash,
		Model:       r.Model,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
		Document:    r.Document,
	}
	if parsed, err := wafir.Parse(r.Document); err == nil {
		if sec, err := wafir.ToSecLang(parsed); err == nil {
			dto.SecLang = sec
		}
	}
	return dto
}

// wafirProvider picks the LLM backend for a generation request: a specific profile
// (profile_id query param, for comparing models) or the active/default provider.
func (s *Server) wafirProvider(r *http.Request) (llm.Provider, agent.Config, bool, string) {
	if pid := r.URL.Query().Get("profile_id"); pid != "" {
		id, err := strconv.ParseInt(pid, 10, 64)
		if err != nil {
			return nil, agent.Config{}, false, "invalid profile_id"
		}
		prov, cfg, ok := s.providerForProfile(id)
		return prov, cfg, ok, ""
	}
	prov, cfg, ok := s.globalProvider()
	return prov, cfg, ok, ""
}

// generateWAFIR runs the corpus WAFIR synthesis pass: it finds the eligible findings
// (verified, representable, proof-bound, no live rule yet), and for each drafts a
// detection with the LLM, re-proves it in Coraza, signs it if it blocks, and stores
// it. Operator-triggered and re-runnable (idempotent on rule id). Mirrors the
// attack-path infer-llm pass; gated on wafir_enabled.
//
// Returns {candidates, generated, validated, failed, model}. Optional query params:
// limit (how many candidates to process; wafirBatchDefault when absent) and
// profile_id (pick a specific backend).
func (s *Server) generateWAFIR(w http.ResponseWriter, r *http.Request) {
	if !s.m.WAFIRGenerationEnabled() {
		writeErr(w, 403, "WAFIR generation is disabled; enable wafir_enabled first")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = wafirBatchDefault
	}
	cands, err := s.m.pg.WAFIRCandidates(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(cands) == 0 {
		writeJSON(w, 200, map[string]any{"candidates": 0, "generated": 0, "validated": 0, "failed": 0})
		return
	}
	prov, cfg, ok, msg := s.wafirProvider(r)
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if !ok {
		writeErr(w, 400, "no LLM provider configured")
		return
	}
	var generated, validated, failed int
	rules := make([]wafirRuleDTO, 0, len(cands))
	for _, cand := range cands {
		ex, _, err := s.buildWAFIRProof(r.Context(), cand.ID)
		if err != nil {
			failed++
			continue
		}
		rule, _, err := s.synthesizeWAFIRForFinding(prov, cfg, cand, ex)
		if err != nil {
			failed++
			log.Printf("[wafir] finding %d synthesis failed: %v", cand.ID, err)
			continue
		}
		generated++
		if rule.Validated {
			validated++
		}
		rules = append(rules, toWAFIRDTO(*rule))
	}
	writeJSON(w, 200, map[string]any{
		"candidates": len(cands),
		"generated":  generated,
		"validated":  validated,
		"failed":     failed,
		"model":      cfg.Model,
		"rules":      rules,
	})
}

// generateFindingWAFIR synthesizes (or re-synthesizes) the WAFIR rule for one finding
// on demand. Gated on wafir_enabled. 422 when the finding's class is not representable
// or it has no bound proof traffic.
func (s *Server) generateFindingWAFIR(w http.ResponseWriter, r *http.Request) {
	if !s.m.WAFIRGenerationEnabled() {
		writeErr(w, 403, "WAFIR generation is disabled; enable wafir_enabled first")
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	class, ok := db.WAFIRClassForFinding(f.VulnClass, f.Name)
	if !ok {
		writeErr(w, 422, "finding class is not representable as a WAFIR rule")
		return
	}
	ex, _, err := s.buildWAFIRProof(r.Context(), id)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	prov, cfg, provOK, msg := s.wafirProvider(r)
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if !provOK {
		writeErr(w, 400, "no LLM provider configured")
		return
	}
	cand := db.WAFIRCandidate{
		ID:        f.ID,
		RefCode:   f.RefCode,
		Severity:  f.Severity,
		VulnClass: f.VulnClass,
		Name:      f.Name,
		Summary:   f.Summary,
		Class:     class,
	}
	rule, _, err := s.synthesizeWAFIRForFinding(prov, cfg, cand, ex)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, toWAFIRDTO(*rule))
}

// getFindingWAFIR returns a finding's live WAFIR rule(s). Read-only, no gate.
func (s *Server) getFindingWAFIR(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	rules, err := s.m.pg.WAFIRRulesForFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	dtos := make([]wafirRuleDTO, 0, len(rules))
	for _, rl := range rules {
		dtos = append(dtos, toWAFIRDTO(rl))
	}
	writeJSON(w, 200, map[string]any{"finding_id": strconv.FormatInt(id, 10), "rules": dtos})
}

// attachWAFIRRulesForExport populates each finding's WAFIRRuleDoc with its live rule
// document for the markdown export. Best-effort: a read error or a finding with no
// rule leaves the field empty (no WAFIR block emitted for it).
func (s *Server) attachWAFIRRulesForExport(fs []*db.DBFinding) {
	for _, f := range fs {
		rules, err := s.m.pg.WAFIRRulesForFinding(f.ID)
		if err != nil || len(rules) == 0 {
			continue
		}
		f.WAFIRRuleDoc = []byte(rules[0].Document)
	}
}

// listWAFIRRules returns the live WAFIR rules across the corpus, newest first.
// Read-only, no gate. Optional ?limit.
func (s *Server) listWAFIRRules(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rules, err := s.m.pg.AllWAFIRRules(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	dtos := make([]wafirRuleDTO, 0, len(rules))
	for _, rl := range rules {
		dtos = append(dtos, toWAFIRDTO(rl))
	}
	writeJSON(w, 200, map[string]any{"rules": dtos, "count": len(dtos)})
}
