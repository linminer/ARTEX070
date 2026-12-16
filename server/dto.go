package server

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/traffic"
)

// DTO/serialization layer: each handler emits EXACTLY the frontend's spec shapes
// (artex/web/src/lib/types.ts). These reshape db package structs so the
// internal DB model never leaks over the API. The db structs and the frontend are
// the canonical contracts; this file maps one onto the other.

func i64s(v int64) string { return strconv.FormatInt(v, 10) }

func rfc3339(t time.Time) string { return t.Format(time.RFC3339) }

// rawString stringifies a json.RawMessage, returning "" for empty/nil so omitempty
// fields drop out.
func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return string(raw)
}

// ---- Task (frontend "Task") ---- created_at as RFC3339, plus a derived status.
type TaskDTO struct {
	ID                  string             `json:"id"`
	ExplorationID       int64              `json:"exploration_id"`
	Name                string             `json:"name"` // optional task name; empty = unnamed
	CategoryID          *int64             `json:"category_id,omitempty"`
	CategoryName        string             `json:"category_name,omitempty"`
	Pinned              bool               `json:"pinned"`
	PinnedAt            string             `json:"pinned_at,omitempty"`
	Description         string             `json:"description"`
	Goal                string             `json:"goal"`
	Status              string             `json:"status"` // created | running | paused | done | failed
	CreatedAt           string             `json:"created_at"`
	CreatedUnix         int64              `json:"created_unix"`       // created_at as unix seconds (for run-duration calc)
	CompletedAt         string             `json:"completed_at"`       // RFC3339 finish time (done/failed); "" if unfinished
	CompletedUnix       int64              `json:"completed_unix"`     // completed_at as unix seconds (0 if unfinished)
	LastActivity        int64              `json:"last_activity_unix"` // unix seconds of the last activity (0 if none)
	Paused              bool               `json:"paused"`
	Queued              bool               `json:"queued"`
	Tokens              TokenTotalDTO      `json:"tokens"` // whole-task token consumption
	GoalsTotal          int                `json:"goals_total"`
	GoalsMet            int                `json:"goals_met"`
	InFlight            int                `json:"in_flight"`                // number of running Workers (intents with state=running)
	Findings            FindingSeverityDTO `json:"findings"`                 // findings registered for this task (findings table, bucketed by severity)
	LLMProfileID        *int64             `json:"llm_profile_id,omitempty"` // LLM profile used for this task; nil = default
	LLMProfileIDs       []int64            `json:"llm_profile_ids"`
	ActiveLLMProfileID  *int64             `json:"active_llm_profile_id,omitempty"`
	LLMRotate           bool               `json:"llm_rotate"`
	LLMFailoverState    string             `json:"llm_failover_state"`
	LLMFailoverReason   string             `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs       []string           `json:"source_task_ids"`
	ArchiveBlockedBy    string             `json:"archive_blocked_by_task_id,omitempty"`
	CompanyIDs          []int64            `json:"company_ids"`
	CoverageEnabled     bool               `json:"coverage_enabled"` // asset coverage feature switch (fixed at creation)
	TaskMode            string             `json:"task_mode"`
	CoverageProfile     string             `json:"coverage_profile,omitempty"`
	CoverageRiskClasses []string           `json:"coverage_risk_classes,omitempty"`
	PlanQuietMode       bool               `json:"plan_quiet_mode"` // planner quiet-mode switch (#86), editable mid-run
	TargetGate          bool               `json:"target_gate"`     // approval gate for asset targets, opt-in, editable mid-run
	Turbo               bool               `json:"turbo"`           // Turbo mode: approval requests of the task are accepted automatically; off by default, editable mid-run
	// Planner recovery state; task detail only, absent without a planner_progress row.
	Planning *PlanningDTO `json:"planning,omitempty"`
}

// PlanningDTO is a task's planner_progress row: state, why, the consecutive
// failures on unchanged input, and when planning is next checked (null when
// it waits for new input or a Resume).
type PlanningDTO struct {
	State       string  `json:"state"`
	Reason      string  `json:"reason"`
	Failures    int     `json:"failures"`
	NextCheckAt *string `json:"next_check_at"`
}

func planningDTO(p db.PlanningProgress) *PlanningDTO {
	if p.State == "" {
		return nil
	}
	out := &PlanningDTO{State: p.State, Reason: p.Reason, Failures: p.Failures}
	if p.NextCheck != nil {
		next := rfc3339(*p.NextCheck)
		out.NextCheckAt = &next
	}
	return out
}

// FindingSeverityDTO is the per-severity finding count shown in the task list (critical/high/medium/low).
type FindingSeverityDTO struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func applyTaskArchiveBlocker(dto *TaskDTO, blockers map[int64]int64) {
	if dto == nil || len(blockers) == 0 {
		return
	}
	taskID, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		return
	}
	applyTaskArchiveBlockerID(dto, blockers[taskID])
}

// applyTaskArchiveBlockerID records dependentID as the task's archive blocker;
// 0 (nothing blocks it) leaves the DTO unchanged.
func applyTaskArchiveBlockerID(dto *TaskDTO, dependentID int64) {
	if dto == nil || dependentID <= 0 {
		return
	}
	dto.ArchiveBlockedBy = strconv.FormatInt(dependentID, 10)
}

// TokenTotalDTO is a whole-task (all agents) token aggregate.
type TokenTotalDTO struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

func tokenTotalDTO(u db.TokenUsage) TokenTotalDTO {
	return TokenTotalDTO{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
	}
}

func taskDTO(t *Task, status string) TaskDTO {
	lifecycle := t.lifecycleSnapshot()
	llmState := t.llmStateSnapshot()
	sourceIDs := make([]string, 0, len(lifecycle.SourceTaskIDs))
	for _, id := range lifecycle.SourceTaskIDs {
		sourceIDs = append(sourceIDs, i64s(id))
	}
	profileIDs := append(make([]int64, 0, len(llmState.ProfileIDs)), llmState.ProfileIDs...)
	return TaskDTO{
		ID:                  t.ID,
		ExplorationID:       t.ExpID,
		Name:                lifecycle.Name,
		CategoryID:          lifecycle.CategoryID,
		CategoryName:        lifecycle.CategoryName,
		Pinned:              lifecycle.PinnedAt > 0,
		PinnedAt:            completedRFC(lifecycle.PinnedAt),
		Description:         t.Description,
		Goal:                t.Goal,
		Status:              status,
		CreatedAt:           rfc3339(time.Unix(t.CreatedAt, 0)),
		CreatedUnix:         t.CreatedAt,
		CompletedAt:         completedRFC(lifecycle.CompletedAt),
		CompletedUnix:       lifecycle.CompletedAt,
		Paused:              lifecycle.Paused,
		Queued:              lifecycle.Queued,
		LLMProfileID:        llmState.ProfileID,
		LLMProfileIDs:       profileIDs,
		ActiveLLMProfileID:  llmState.ActiveID,
		LLMRotate:           llmState.Rotate,
		LLMFailoverState:    llmState.FailoverState,
		LLMFailoverReason:   llmState.FailoverReason,
		SourceTaskIDs:       sourceIDs,
		CompanyIDs:          lifecycle.CompanyIDs,
		CoverageEnabled:     t.CoverageEnabled,
		TaskMode:            t.TaskMode,
		CoverageProfile:     t.CoverageProfile,
		CoverageRiskClasses: t.CoverageRiskClasses,
		PlanQuietMode:       t.PlanQuietMode,
		TargetGate:          t.targetGate.Load(),
		Turbo:               t.turbo.Load(),
	}
}

// completedRFC renders a unix completion time as RFC3339, or "" when unset (0).
func completedRFC(unix int64) string {
	if unix == 0 {
		return ""
	}
	return rfc3339(time.Unix(unix, 0))
}

// ---- TrafficExchange (frontend "TrafficExchange") ---- ts as RFC3339.
type TrafficExchangeDTO struct {
	ID          string `json:"id"`
	TS          string `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Rewritten   bool   `json:"rewritten"`
}

func trafficDTOs(ex []traffic.ExchangeMeta) []TrafficExchangeDTO {
	out := make([]TrafficExchangeDTO, 0, len(ex))
	for _, e := range ex {
		out = append(out, TrafficExchangeDTO{
			ID:          e.ID,
			TS:          rfc3339(time.Unix(e.TS, 0)),
			Host:        e.Host,
			Method:      e.Method,
			URL:         e.URL,
			Status:      e.Status,
			ContentType: e.ContentType,
			RespLen:     e.RespLen,
			Rewritten:   e.Rewritten,
		})
	}
	return out
}

// ---- TaskNode (frontend "TaskNode") — frontier, intents, exploration graph nodes ----

type TaskNodeDTO struct {
	ID           string `json:"id"`
	Type         string `json:"type"` // db Node.Kind
	Payload      string `json:"payload,omitempty"`
	Priority     int    `json:"priority"`
	State        string `json:"state"`
	Origin       string `json:"origin"`
	TS           string `json:"ts"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
	DeleteReason string `json:"delete_reason,omitempty"` // deletion reason when the intent is soft-deleted (state='deleted')
}

func taskNodeDTO(n *db.Node) TaskNodeDTO {
	d := TaskNodeDTO{
		ID:           i64s(n.ID),
		Type:         n.Kind,
		Payload:      rawString(n.Payload),
		DeleteReason: n.DeleteReason,
		Priority:     n.Priority,
		State:        n.State,
		Origin:       n.Origin,
		TS:           rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// GoalDTO is a goal node with its payload unpacked into text/vulnclass — the shape
// the overview "Goal Management" UI works with (vs TaskNodeDTO which carries raw payload JSON).
type GoalDTO struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
	State     string `json:"state"`
	Origin    string `json:"origin,omitempty"`
	TS        string `json:"ts"`
}

func goalDTO(n *db.Node) GoalDTO {
	var p struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return GoalDTO{
		ID:        i64s(n.ID),
		Text:      p.Text,
		VulnClass: p.VulnClass,
		State:     n.State,
		Origin:    n.Origin,
		TS:        rfc3339(n.CreatedAt),
	}
}

func goalDTOs(in []*db.Node) []GoalDTO {
	out := make([]GoalDTO, 0, len(in))
	for _, n := range in {
		out = append(out, goalDTO(n))
	}
	return out
}

// ConstraintDTO is one operation constraint (allow/deny) for the overview "Constraint Management" UI.
type ConstraintDTO struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // allow | deny
	Text   string `json:"text"`
	Origin string `json:"origin,omitempty"`
	TS     string `json:"ts,omitempty"`
}

func taskNodeDTOs(in []*db.Node) []TaskNodeDTO {
	out := make([]TaskNodeDTO, 0, len(in))
	for _, n := range in {
		out = append(out, taskNodeDTO(n))
	}
	return out
}

// ---- Edge (frontend "Edge") — exploration edges and asset edges ----

type EdgeDTO struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

func edgeDTO(e db.Edge) EdgeDTO {
	return EdgeDTO{Src: i64s(e.From), Dst: i64s(e.To), Rel: e.Rel}
}

func edgeDTOs(in []db.Edge) []EdgeDTO {
	out := make([]EdgeDTO, 0, len(in))
	for _, e := range in {
		out = append(out, edgeDTO(e))
	}
	return out
}

// ---- Coverage asset references ----

type CoverageAssetRefDTO struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

func coverageAssetRefDTO(ref db.AssetRef) CoverageAssetRefDTO {
	out := CoverageAssetRefDTO{
		ID: ref.ID, Kind: ref.Kind, State: ref.State, Summary: ref.Summary, Inherited: ref.Inherited,
	}
	if ref.SourceTaskID > 0 {
		out.SourceTaskID = i64s(ref.SourceTaskID)
	}
	return out
}

// ---- Finding (frontend "Finding") ----

type FindingDTO struct {
	TrafficCount          int                        `json:"traffic_count"`
	EvidenceVersion       int64                      `json:"evidence_version"`
	ReportEvidenceVersion int64                      `json:"report_evidence_version"`
	ReportStale           bool                       `json:"report_stale"`
	TrafficBindings       []db.FindingTrafficBinding `json:"traffic_bindings,omitempty"`
	PoELevel              int                        `json:"poe_level"`
	VerificationStatus    string                     `json:"verification_status"`
	VerificationNote      string                     `json:"verification_note"`
	Counterevidence       string                     `json:"counterevidence,omitempty"`      // what was tested and did not work; optional
	ConfidenceRationale   string                     `json:"confidence_rationale,omitempty"` // why the conclusion holds; optional
	LastRetestAt          string                     `json:"last_retest_at,omitempty"`       // most recent completed retest time (RFC3339); "" = never retested
	LastRetestVerdict     string                     `json:"last_retest_verdict,omitempty"`  // reproduced | fixed | inconclusive

	ID            string   `json:"id"`
	FindingID     string   `json:"finding_id,omitempty"` // standalone findings-table id — the handle for status updates
	RefCode       string   `json:"ref_code,omitempty"`   // stable human-readable id "ARTEX-F-000123" for downstream linkage
	VulnClass     string   `json:"vulnclass"`
	Name          string   `json:"name,omitempty"`       // vulnerability name; the frontend falls back to displaying vulnclass when empty
	Categories    []string `json:"categories,omitempty"` // auto-detected category keys (from vulnclass/name); drives the category badges + filter. See db.FindingCategoriesFor / db.FindingCategoryList.
	Severity      string   `json:"severity"`             // critical | high | medium | low
	Status        string   `json:"status"`               // pending | in_progress | confirmed | resolved | fixed | false_positive | ignored | duplicate | risk_accepted
	ReportState   string   `json:"report_state"`         // none | submitted | accepted | rejected | duplicate; workflow stage, not a triage verdict
	AffectedParty string   `json:"affected_party"`       // self | external | unknown — whose asset/secret the finding concerns
	Summary       string   `json:"summary"`
	Evidence      string   `json:"evidence"`
	Report        string   `json:"report,omitempty"`       // detailed report (Markdown); returned only by the detail endpoint, empty in lists
	DuplicateOf   string   `json:"duplicate_of,omitempty"` // ref code of the canonical finding this was collapsed into by dedup; set only on findings whose status is 'duplicate', detail endpoint only

	IntentID        string            `json:"intent_id,omitempty"`
	ParamID         string            `json:"param_id,omitempty"`
	TaskID          string            `json:"task_id,omitempty"`
	TaskDescription string            `json:"task_description,omitempty"`
	SourceTaskID    string            `json:"source_task_id,omitempty"`
	Inherited       bool              `json:"inherited,omitempty"`
	Assets          []FindingAssetDTO `json:"assets,omitempty"`
	TS              string            `json:"ts"`
}

// FindingAssetDTO is one asset a finding is anchored to, pre-labelled for display.
type FindingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// assetLabel renders an asset's most identifying field for compact display.
func assetLabel(a *db.Asset) string {
	switch {
	case a.URL != "":
		if a.Method != "" {
			return a.Method + " " + a.URL
		}
		return a.URL
	case a.Domain != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil && *a.Port > 0 {
			return net.JoinHostPort(a.IP, strconv.Itoa(*a.Port))
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	case a.BundleID != "":
		return a.BundleID
	case a.ServiceName != "":
		return a.ServiceName
	case a.RootDomain != "":
		return a.RootDomain
	default:
		return "#" + i64s(a.ID)
	}
}

// findingPayload mirrors the JSON written by the worker's report_finding tool
// (agent/tools.go addFinding): {vulnclass, severity, summary, evidence:{by,poc}}.
type findingPayload struct {
	VulnClass     string          `json:"vulnclass"`
	Name          string          `json:"name"`
	Severity      string          `json:"severity"`
	Summary       string          `json:"summary"`
	Evidence      json.RawMessage `json:"evidence"`
	AffectedParty string          `json:"affected_party"`
}

func findingDTO(n *db.Node) FindingDTO {
	var p findingPayload
	_ = json.Unmarshal(n.Payload, &p)
	affectedParty := p.AffectedParty
	if affectedParty == "" {
		affectedParty = db.AffectedPartyUnknown
	}
	d := FindingDTO{
		ID:            i64s(n.ID),
		VulnClass:     p.VulnClass,
		Name:          p.Name,
		Categories:    db.FindingCategoriesFor(p.VulnClass, p.Name),
		Severity:      p.Severity,
		Status:        db.FindingPending,
		AffectedParty: affectedParty,
		Summary:       p.Summary,
		Evidence:      rawString(p.Evidence),
		TS:            rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// findingDTOsForTask converts a task's finding nodes to DTOs, stamping each with
// the owning task's id/description so the global findings page can group across tasks.
// meta maps node id → the standalone findings row (id + status + asset ids), so the
// per-task view shows the same triage state and anchored assets as the global page;
// nodes with no row keep the 'pending' default and no finding_id (not editable).
// assets pre-resolves the anchored asset rows for label rendering.
func findingDTOsForTask(t *Task, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	return findingDTOsForOwner(t.ID, t.Description, in, meta, assets)
}

func findingDTOsForOwner(taskID, description string, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	out := make([]FindingDTO, 0, len(in))
	for _, n := range in {
		d := findingDTO(n)
		d.TaskID = taskID
		d.TaskDescription = description
		if m, ok := meta[n.ID]; ok {
			d.FindingID = i64s(m.ID)
			d.RefCode = m.RefCode
			d.Status = m.Status
			d.TrafficCount = m.TrafficCount
			d.Assets = findingAssetDTOs(m.AssetIDs, assets)
		}
		out = append(out, d)
	}
	return out
}

// findingAssetDTOs maps anchored asset ids to display DTOs, skipping ids whose
// asset row is missing (e.g. deleted).
func findingAssetDTOs(ids []int64, assets map[int64]*db.Asset) []FindingAssetDTO {
	var out []FindingAssetDTO
	for _, aid := range ids {
		if a := assets[aid]; a != nil {
			out = append(out, FindingAssetDTO{ID: i64s(a.ID), Type: a.Type, Label: assetLabel(a)})
		}
	}
	return out
}

// findingFromDB converts a standalone DBFinding row to a FindingDTO. task_id and
// task_description are empty when the originating task has been deleted (NULL).
func findingFromDB(f *db.DBFinding, assets map[int64]*db.Asset) FindingDTO {
	status := f.Status
	if status == "" {
		status = db.FindingPending
	}
	reportState := f.ReportState
	if reportState == "" {
		reportState = db.FindingReportNone
	}
	d := FindingDTO{
		ID:           i64s(f.ID),
		FindingID:    i64s(f.ID),
		RefCode:      f.RefCode,
		TrafficCount: f.TrafficCount, EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
		ReportStale: f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion, TrafficBindings: f.TrafficBindings,
		PoELevel: f.PoELevel, VerificationStatus: f.VerificationStatus, VerificationNote: f.VerificationNote,
		Counterevidence: f.Counterevidence, ConfidenceRationale: f.ConfidenceRationale,
		VulnClass:     f.VulnClass,
		Name:          f.Name,
		Categories:    db.FindingCategoriesFor(f.VulnClass, f.Name),
		Severity:      f.Severity,
		Status:        status,
		ReportState:   reportState,
		AffectedParty: f.AffectedParty,
		Summary:       f.Summary,
		Evidence:      f.Evidence,
		Report:        f.Report,
		TS:            rfc3339(f.CreatedAt),
	}
	if f.LastRetestAt != nil {
		d.LastRetestAt = rfc3339(*f.LastRetestAt)
		d.LastRetestVerdict = f.LastRetestVerdict
	}
	// Only surface the canonical back-pointer for findings that are actually
	// duplicates; a stale pointer on a reverted finding is not shown.
	if f.DuplicateOf != nil && status == db.FindingDuplicate {
		d.DuplicateOf = db.FindingRefCode(*f.DuplicateOf)
	}
	d.Assets = findingAssetDTOs(f.AssetIDs, assets)
	if f.TaskID != nil {
		d.TaskID = i64s(*f.TaskID)
		d.TaskDescription = f.TaskDescription
	}
	if f.NodeID != nil {
		d.IntentID = "" // node_id is the finding node, not the intent; keep IntentID empty
	}
	return d
}

// ---- Attack path (curated causal chain) ----

// attackPathFindingNode renders one finding as a TaskNode for the attack-path
// graph, reusing the exploration-graph canvas's node shape (type="finding", a
// payload the canvas's finding summary reads as name+summary). The finding's
// category taxonomy is surfaced by prefixing the displayed name with its category
// label(s) (e.g. "[Remote code execution] SQLi via id") and is also carried in a
// categories field for clients that color by it. The node id is the standalone
// findings-table id — the same id space finding_links edges use.
func attackPathFindingNode(f *db.DBFinding) TaskNodeDTO {
	name := f.Name
	if name == "" {
		name = f.VulnClass
	}
	cats := db.FindingCategoriesFor(f.VulnClass, f.Name)
	if len(cats) > 0 {
		labels := make([]string, 0, len(cats))
		for _, k := range cats {
			labels = append(labels, db.FindingCategoryLabel(k))
		}
		name = "[" + strings.Join(labels, ", ") + "] " + name
	}
	payload, _ := json.Marshal(map[string]any{
		"vulnclass":  f.VulnClass,
		"name":       name,
		"severity":   f.Severity,
		"summary":    f.Summary,
		"categories": cats,
		"ref_code":   f.RefCode,
	})
	status := f.Status
	if status == "" {
		status = db.FindingPending
	}
	return TaskNodeDTO{
		ID:       i64s(f.ID),
		Type:     "finding",
		Payload:  string(payload),
		Priority: 9,
		State:    status,
		Origin:   f.Worker,
		TS:       rfc3339(f.CreatedAt),
	}
}

// attackPathGraph builds the {nodes, edges} the attack-path tab renders. nodes are
// the given findings (keyed by findings-table id); edges are the finding→finding
// links, labelled by link kind (enables / pivots_to / escalates). Asset-target
// links are not rendered as nodes in this slice (the shared canvas has no asset
// node kind) — only finding→finding edges whose both endpoints are present appear.
func attackPathGraph(findings map[int64]*db.DBFinding, links []db.FindingLink) ([]TaskNodeDTO, []EdgeDTO) {
	ids := make([]int64, 0, len(findings))
	for id := range findings {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	nodes := make([]TaskNodeDTO, 0, len(ids))
	for _, id := range ids {
		nodes = append(nodes, attackPathFindingNode(findings[id]))
	}
	edges := make([]EdgeDTO, 0, len(links))
	for _, l := range links {
		if l.ToFindingID == nil {
			continue // finding→asset links are stored but not drawn in this slice
		}
		if findings[l.FromFindingID] == nil || findings[*l.ToFindingID] == nil {
			continue
		}
		edges = append(edges, EdgeDTO{Src: i64s(l.FromFindingID), Dst: i64s(*l.ToFindingID), Rel: l.Kind})
	}
	return nodes, edges
}

// ---- Activity (frontend "Activity") ----

type ActivityDTO struct {
	Seq          int64           `json:"seq"`                 // db Activity.ID
	IntentID     string          `json:"intent_id,omitempty"` // db NodeID
	Worker       string          `json:"worker"`
	TS           string          `json:"ts"` // db CreatedAt
	Kind         string          `json:"kind"`
	Tool         string          `json:"tool,omitempty"`
	ToolUseID    string          `json:"tool_use_id,omitempty"`
	IsError      bool            `json:"is_error"`
	Summary      string          `json:"summary"`
	Detail       string          `json:"detail,omitempty"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	SourceTaskID string          `json:"source_task_id,omitempty"`
	Inherited    bool            `json:"inherited,omitempty"`
	MainSeg      *int            `json:"main_seg,omitempty"` // main-agent conversation segment (nil for non-mainagent rows)
	// token usage (set only on kind='result'); used for per-session token totals.
	InputTokens      *int `json:"input_tokens,omitempty"`
	OutputTokens     *int `json:"output_tokens,omitempty"`
	CacheReadTokens  *int `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int `json:"cache_write_tokens,omitempty"`
}

func activityDTO(a db.Activity) ActivityDTO {
	intent := ""
	if a.NodeID != nil {
		intent = i64s(*a.NodeID)
	}
	d := ActivityDTO{
		Seq:              a.ID,
		IntentID:         intent,
		Worker:           a.Worker,
		TS:               rfc3339(a.CreatedAt),
		Kind:             a.Kind,
		Tool:             a.Tool,
		ToolUseID:        a.ToolUseID,
		IsError:          a.IsError,
		Summary:          a.Summary,
		Detail:           a.Detail, // list endpoint leaves this empty (lazy)
		Metadata:         a.Metadata,
		InputTokens:      a.InputTokens,
		OutputTokens:     a.OutputTokens,
		CacheReadTokens:  a.CacheReadTokens,
		CacheWriteTokens: a.CacheWriteTokens,
		MainSeg:          a.MainSeg,
	}
	if a.SourceTaskID > 0 {
		d.SourceTaskID = i64s(a.SourceTaskID)
	}
	d.Inherited = a.Inherited
	return d
}

func activityDTOs(in []db.Activity) []ActivityDTO {
	out := make([]ActivityDTO, 0, len(in))
	for _, a := range in {
		out = append(out, activityDTO(a))
	}
	return out
}

// ---- Agent (frontend "Agent") — string id ----

type AgentDTO struct {
	ID               string `json:"id"`
	Key              string `json:"key"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Role             string `json:"role"`
	Builtin          bool   `json:"builtin"`
	Enabled          bool   `json:"enabled"`
	MaxTurns         int    `json:"max_turns"`
	RunSecs          int    `json:"run_seconds"`
	WebSearch        bool   `json:"web_search"`
	InteractiveShell bool   `json:"interactive_shell"`
	LLMProfileID     *int64 `json:"llm_profile_id"` // bound LLM profile; null = follow the task/global setting
	// P3 post-trigger handling policy (only meaningful for custom agents).
	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
	// binding counts (populated only by the list endpoint) — shown on agent cards.
	McpCount   int `json:"mcp_count"`
	SkillCount int `json:"skill_count"`
	ToolCount  int `json:"tool_count"`
}

func agentDTO(a *db.Agent) AgentDTO {
	return AgentDTO{
		ID:                 i64s(a.ID),
		Key:                a.Key,
		Name:               a.Name,
		Description:        a.Description,
		Role:               a.Role,
		Builtin:            a.Builtin,
		Enabled:            a.Enabled,
		MaxTurns:           a.MaxTurns,
		RunSecs:            a.RunSecs,
		WebSearch:          a.WebSearch,
		InteractiveShell:   a.InteractiveShell,
		LLMProfileID:       a.LLMProfileID,
		TriggerRunMode:     a.TriggerRunMode,
		TriggerMergeMode:   a.TriggerMergeMode,
		TriggerMaxParallel: a.TriggerMaxParallel,
	}
}

func agentDTOs(in []*db.Agent) []AgentDTO {
	out := make([]AgentDTO, 0, len(in))
	for _, a := range in {
		out = append(out, agentDTO(a))
	}
	return out
}

// ---- LLMProfile (frontend "LLMProfile") — string id ----

type LLMProfileDTO struct {
	llmpolicy.Options
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Format          string  `json:"format"`
	BaseURL         string  `json:"base_url,omitempty"`
	Proxy           string  `json:"proxy,omitempty"` // masked: the placeholder when set
	ProxySet        bool    `json:"proxy_set"`
	Model           string  `json:"model"`
	APIKeyHint      string  `json:"api_key_hint,omitempty"`
	RatePerSecond   float64 `json:"rate_per_second"`
	RatePerMinute   float64 `json:"rate_per_minute"`
	ContextWindowK  int     `json:"context_window_k"`
	ThinkingType    string  `json:"thinking_type"`
	ReasoningEffort string  `json:"reasoning_effort"`
	IsDefault       bool    `json:"is_default"`
	// Pooling (failover) parameters: higher priority is picked first (the active
	// profile is always the chain head); pool_exclude=true excludes it as a failover target, though agents/tasks can still bind it explicitly.
	Priority    int  `json:"priority"`
	PoolExclude bool `json:"pool_exclude"`
	// Send/receive mode: true=streaming (SSE) | false=non-streaming. No omitempty —
	// false must appear in the response, otherwise the frontend cannot read "non-streaming" and the switch falls back to streaming by default.
	Streaming bool `json:"streaming"`
	// Per-reply output cap (0=do not send; the server default applies) and which
	// request field name it uses (''=max_tokens | 'max_completion_tokens', only meaningful for the openai format).
	MaxTokens      int    `json:"max_tokens"`
	MaxTokensField string `json:"max_tokens_field"`
	// Custom session header name: when non-empty, every request carries this HTTP header,
	// its value = the current session/intent's session id. '' = do not send. For gateways that key prompt caching/sticky routing off a session-id header.
	SessionHeaderKey string `json:"session_header_key"`
	// Custom User-Agent: when non-empty, every outbound LLM request overrides its
	// User-Agent header with this value. '' = do not override (keep the default UA).
	UserAgent        string `json:"user_agent"`
	CustomHeadersSet bool   `json:"custom_headers_set"`
	// This profile's retry overrides (connect / empty response / same-provider safe
	// window). Per item attempts: 0=inherit the global policy | -1=disable that retry
	// layer | >0=count; interval_ms: 0=default exponential backoff | >0=use that fixed millisecond interval. All zero = fully follow the global policy, i.e. the historical behavior.
	Retry db.RetryOverride `json:"retry"`
	// Cost ledger prices, EUR per 1M tokens; 0 = unset.
	PriceInputPerM      float64 `json:"price_input_per_m"`
	PriceOutputPerM     float64 `json:"price_output_per_m"`
	PriceCacheReadPerM  float64 `json:"price_cache_read_per_m"`
	PriceCacheWritePerM float64 `json:"price_cache_write_per_m"`
}

func llmProfileDTO(p *db.LLMProfile) LLMProfileDTO {
	return LLMProfileDTO{
		ID:               i64s(p.ID),
		Name:             p.Name,
		Format:           p.Format,
		BaseURL:          p.BaseURL,
		Proxy:            maskedSecret(p.Proxy),
		ProxySet:         p.Proxy != "",
		Model:            p.Model,
		APIKeyHint:       p.APIKeyHint,
		RatePerSecond:    p.RatePerSecond,
		RatePerMinute:    p.RatePerMinute,
		ContextWindowK:   p.ContextWindowK,
		ThinkingType:     p.ThinkingType,
		ReasoningEffort:  p.ReasoningEffort,
		IsDefault:        p.IsDefault,
		Priority:         p.Priority,
		PoolExclude:      p.PoolExclude,
		Streaming:        p.Streaming,
		MaxTokens:        p.MaxTokens,
		MaxTokensField:   p.MaxTokensField,
		SessionHeaderKey: p.SessionHeaderKey,
		UserAgent:        p.UserAgent,
		CustomHeadersSet: p.CustomHeaders != "",
		Options:          p.Options,
		Retry:            p.Retry,

		PriceInputPerM:      p.PriceInputPerM,
		PriceOutputPerM:     p.PriceOutputPerM,
		PriceCacheReadPerM:  p.PriceCacheReadPerM,
		PriceCacheWritePerM: p.PriceCacheWritePerM,
	}
}

func llmProfileDTOs(in []*db.LLMProfile) []LLMProfileDTO {
	out := make([]LLMProfileDTO, 0, len(in))
	for _, p := range in {
		out = append(out, llmProfileDTO(p))
	}
	return out
}

// idStrings formats a slice of int64 ids as strings (for visibility agent ids).
func idStrings(in []int64) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, i64s(v))
	}
	return out
}
