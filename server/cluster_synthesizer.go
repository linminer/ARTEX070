package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// clusterMemberDTO is one member finding as the UI lists it.
type clusterMemberDTO struct {
	FindingID int64  `json:"finding_id"`
	Role      string `json:"role"`
	RefCode   string `json:"ref_code"`
	Severity  string `json:"severity"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
}

// clusterDTO is a cluster with its members, as the Clusters view and the finding badge read it.
type clusterDTO struct {
	ID                int64              `json:"id"`
	CompanyID         *int64             `json:"company_id"`
	Title             string             `json:"title"`
	RootCause         string             `json:"root_cause"`
	SynthesizedReport string             `json:"synthesized_report"`
	Severity          string             `json:"severity"`
	BlastRadius       json.RawMessage    `json:"blast_radius,omitempty"`
	Status            string             `json:"status"`
	Model             string             `json:"model"`
	MemberCount       int                `json:"member_count"`
	Members           []clusterMemberDTO `json:"members"`
	CreatedAt         string             `json:"created_at"`
	UpdatedAt         string             `json:"updated_at"`
}

func toClusterDTO(c db.FindingCluster, members []db.ClusterMember) clusterDTO {
	ms := make([]clusterMemberDTO, 0, len(members))
	for _, m := range members {
		ms = append(ms, clusterMemberDTO{
			FindingID: m.FindingID, Role: m.Role, RefCode: m.RefCode,
			Severity: m.Severity, VulnClass: m.VulnClass, Name: m.Name,
		})
	}
	count := c.MemberCount
	if count == 0 {
		count = len(ms)
	}
	return clusterDTO{
		ID: c.ID, CompanyID: c.CompanyID, Title: c.Title, RootCause: c.RootCause,
		SynthesizedReport: c.SynthesizedReport, Severity: c.Severity, BlastRadius: c.BlastRadius,
		Status: c.Status, Model: c.Model, MemberCount: count, Members: ms,
		CreatedAt: rfc3339(c.CreatedAt), UpdatedAt: rfc3339(c.UpdatedAt),
	}
}

// listClusters returns the root-cause clusters for one company (company_id; <=0 =
// instance-wide), each with its members: GET /api/exploration/clusters. Dismissed clusters
// are hidden unless include_dismissed=1. Reading is never gated on the clustering toggle.
func (s *Server) listClusters(w http.ResponseWriter, r *http.Request) {
	companyID, _ := strconv.ParseInt(r.URL.Query().Get("company_id"), 10, 64)
	includeDismissed := r.URL.Query().Get("include_dismissed") == "1"
	clusters, err := s.m.pg.ClustersForCompany(companyID, includeDismissed)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]clusterDTO, 0, len(clusters))
	for _, c := range clusters {
		members, err := s.m.pg.ClusterMembers(c.ID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out = append(out, toClusterDTO(c, members))
	}
	writeJSON(w, 200, map[string]any{"clusters": out, "company_id": companyID})
}

// findingClusterInfo returns the active cluster a finding belongs to (or null):
// GET /api/exploration/findings/{id}/cluster. Drives the finding detail's cluster badge.
func (s *Server) findingClusterInfo(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	c, members, ok, err := s.m.pg.ClusterForFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeJSON(w, 200, map[string]any{"cluster": nil})
		return
	}
	dto := toClusterDTO(c, members)
	writeJSON(w, 200, map[string]any{"cluster": dto})
}

// setClusterStatus vets one root-cause cluster: PATCH /api/exploration/clusters/{id} with
// {"status":"confirmed|dismissed|proposed"}. Confirming marks a cluster real (and makes it
// eligible for synthesis and the grouped export); dismissing frees its members for
// re-clustering (SetClusterStatus deletes the membership rows). The vet is a free
// operator action, so it is not gated on the clustering LLM toggle. Phase D gives it a UI.
func (s *Server) setClusterStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad cluster id")
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad body")
		return
	}
	if err := s.m.pg.SetClusterStatus(id, body.Status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "cluster not found")
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "status": body.Status})
}

// synthesizeCluster writes one cluster's client-facing root-cause report:
// POST /api/exploration/clusters/{id}/synthesize. It reads the cluster's members with
// their evidence, asks the LLM for the aggregate narrative + aggregate severity + the
// single root remediation + blast radius (one call for this cluster), and stores it
// (SetClusterSynthesis). Gated on the default-off root_cause_clustering setting. Optional
// profile_id picks a specific backend. Returns {id, members, severity, model, stop_reason}.
func (s *Server) synthesizeCluster(w http.ResponseWriter, r *http.Request) {
	if !s.m.RootCauseClusteringEnabled() {
		writeErr(w, 403, "root-cause clustering is disabled")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad cluster id")
		return
	}
	cluster, err := s.m.pg.ClusterByID(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "cluster not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if cluster.Status == db.ClusterDismissed {
		writeErr(w, 409, "cluster is dismissed")
		return
	}
	members, err := s.m.pg.ClusterMembersForSynthesis(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(members) == 0 {
		writeErr(w, 409, "cluster has no members to synthesize")
		return
	}

	var (
		prov llm.Provider
		cfg  agent.Config
		ok   bool
	)
	if pid := r.URL.Query().Get("profile_id"); pid != "" {
		pidN, convErr := strconv.ParseInt(pid, 10, 64)
		if convErr != nil {
			writeErr(w, 400, "invalid profile_id")
			return
		}
		prov, cfg, ok = s.providerForProfile(pidN)
	} else {
		prov, cfg, ok = s.globalProvider()
	}
	if !ok {
		writeErr(w, 400, "no LLM provider configured")
		return
	}

	synth, stop, err := s.runClusterSynthesizer(prov, cfg, cluster, members)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if err := s.m.pg.SetClusterSynthesis(id, synth.Report(), synth.Severity, synth.BlastRadius); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id":          id,
		"members":     len(members),
		"severity":    synth.Severity,
		"model":       cfg.Model,
		"stop_reason": stop,
	})
}

// runClusterSynthesizer performs one synthesis round trip for a cluster: build the prompt
// from its members' evidence, call the provider with the shared reasoner timeout, parse
// the narrative. It does NOT persist — the caller stores it. Mirrors runFindingClusterer.
func (s *Server) runClusterSynthesizer(prov llm.Provider, cfg agent.Config, cluster db.FindingCluster, members []db.ClusterSynthMember) (db.ParsedClusterSynthesis, string, error) {
	system, user := db.BuildClusterSynthesisPrompt(cluster, members)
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
		return db.ParsedClusterSynthesis{}, "", err
	}
	synth, err := db.ParseClusterSynthesis(msg.Text())
	if err != nil {
		return db.ParsedClusterSynthesis{}, stop, err
	}
	return synth, stop, nil
}
