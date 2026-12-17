package agent

import (
	"encoding/json"
	"log/slog"
	"os"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Corpus-aware worker context (design: docs/corpus-advisor-design.md, Phase A).
//
// A worker is dispatched with one intent but is largely blind to the body of
// findings the platform already holds. task_brief covers this task's own
// exploration-graph findings; it does not surface what OTHER tasks already found
// on the same assets. This adds a small, deterministic, relevance-ranked block of
// prior findings (from other tasks, anchored to the assets this intent targets) to
// the worker's launch context, so the worker starts informed instead of
// rediscovering known defects.
//
// It is deliberately narrow — a retrieval service, not an LLM advisor (Phase B/C):
//   - Retrieval is the existing asset-overlap primitive (FindingsSharingAssets),
//     which only returns same-asset findings from other tasks in THIS instance.
//     Imported cross-instance findings carry empty asset_ids and are therefore
//     naturally excluded, so the cross-instance-trust question does not arise here.
//   - Output is one-line-per-finding and goes through the data envelope: it is a
//     set of leads to verify, never confirmed facts about this target and never
//     instructions.
//
// Default-off, behind ARTEX_CORPUS_BRIEF.

// CorpusBriefEnv gates corpus-aware worker context. Off unless set to a truthy value.
const CorpusBriefEnv = "ARTEX_CORPUS_BRIEF"

const (
	// corpusBriefCap bounds how many prior findings are injected. Small on purpose:
	// the block is a prime, not a dump, and every item costs prompt tokens.
	corpusBriefCap = 6
	// corpusBriefQueryLimit bounds the retrieval query before ranking/capping.
	corpusBriefQueryLimit = 50
	// corpusBriefSummaryLen trims each one-line summary, matching task_brief.
	corpusBriefSummaryLen = 160
)

func corpusBriefEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(CorpusBriefEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// CorpusBriefEnvDefault exposes the ARTEX_CORPUS_BRIEF env gate so the server can
// use it as the default for the stored corpus_brief_enabled setting — an existing
// env-based config keeps working until an operator writes the toggle.
func CorpusBriefEnvDefault() bool { return corpusBriefEnabled() }

// corpusBriefResolved returns the per-run override the server injected from the
// corpus_brief_enabled setting, or the ARTEX_CORPUS_BRIEF env gate when nothing was
// injected (nil override). This is the single gate the three corpus phases read.
func corpusBriefResolved(override *bool) bool {
	if override != nil {
		return *override
	}
	return corpusBriefEnabled()
}

// SetCorpusBrief installs a per-run override of the corpus-aware-context gate. On a
// ToolSet it governs ask_corpus insertion (Phase B) and the dispatch-time priors
// signal (Phase C); the worker and planner propagate their own override onto the
// per-run ToolSet, exactly like the triage client.
func (t *ToolSet) SetCorpusBrief(on bool) { t.corpusBrief = &on }
func (w *Worker) SetCorpusBrief(on bool)  { w.corpusBrief = &on }
func (p *Planner) SetCorpusBrief(on bool) { p.corpusBrief = &on }

func (t *ToolSet) corpusBriefOn() bool { return corpusBriefResolved(t.corpusBrief) }
func (w *Worker) corpusBriefOn() bool  { return corpusBriefResolved(w.corpusBrief) }

// corpusBriefItem is one prior finding surfaced to the worker. Only the fields a
// worker needs to decide "is this worth re-probing here?" are rendered.
type corpusBriefItem struct {
	FindingID  int64  `json:"finding_id"`
	SourceTask int64  `json:"source_task,omitempty"`
	Class      string `json:"class,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Status     string `json:"status,omitempty"`
	Summary    string `json:"summary,omitempty"`

	// overlap is the number of this intent's assets the finding is anchored to;
	// used for ranking only, never rendered.
	overlap int `json:"-"`
}

// corpusBriefData retrieves prior findings from other tasks anchored to the assets
// this intent targets, ranked by asset overlap then severity then recency, capped.
// Returns nil when the feature is off, there is no asset key to retrieve on, or
// nothing relevant is found — callers render nothing in those cases.
func (t *ToolSet) corpusBriefData(intent *db.Node) []corpusBriefItem {
	if t == nil || intent == nil {
		return nil
	}
	return t.corpusFindingsForAssets(intentAssetIDs(intent))
}

// corpusFindingsForAssets is the shared retrieval: prior findings from other tasks
// anchored to assetIDs, ranked and capped. Phase A's launch block (corpusBriefData)
// and Phase B's on-demand ask_corpus tool both call it. Returns nil when there is no
// asset key or nothing relevant.
func (t *ToolSet) corpusFindingsForAssets(assetIDs []int64) []corpusBriefItem {
	if t == nil || t.ts == nil || len(assetIDs) == 0 {
		return nil // no deterministic retrieval key; retrieval is asset-anchored
	}
	intentAssets := make(map[int64]struct{}, len(assetIDs))
	for _, id := range assetIDs {
		if id > 0 {
			intentAssets[id] = struct{}{}
		}
	}

	nodes, err := t.ts.FindingsSharingAssets(assetIDs, t.taskID, corpusBriefQueryLimit)
	if err != nil {
		slog.Warn("[corpus_brief] retrieval skipped: FindingsSharingAssets failed", "err", err)
		return nil
	}
	if len(nodes) == 0 {
		return nil
	}

	// FindingsSharingAssets already sets n.FindingID from findings.id. Load
	// authoritative status + asset_ids so dismissed findings drop out and overlap
	// reflects the stored anchors, not just the payload.
	findingIDs := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		if n != nil && n.FindingID > 0 {
			findingIDs = append(findingIDs, n.FindingID)
		}
	}
	meta, err := t.ts.FindingDedupMetadata(findingIDs)
	if err != nil {
		slog.Warn("[corpus_brief] retrieval skipped: FindingDedupMetadata failed", "err", err)
		return nil
	}
	return rankCorpusFindings(nodes, meta, intentAssets)
}

// rankCorpusFindings turns retrieved finding nodes + their metadata into the capped,
// ranked worker block. Pure (no DB, no env) so the filtering and ordering are
// unit-testable: drops dismissed/duplicate/empty findings, ranks by asset overlap
// then severity then recency, and caps the result.
func rankCorpusFindings(nodes []*db.Node, meta map[int64]db.FindingDedupMeta, intentAssets map[int64]struct{}) []corpusBriefItem {
	seen := make(map[int64]struct{}, len(nodes))
	items := make([]corpusBriefItem, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.FindingID <= 0 {
			continue
		}
		if _, dup := seen[n.FindingID]; dup {
			continue
		}
		var p struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Severity  string `json:"severity"`
			Status    string `json:"status"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		m := meta[n.FindingID]
		status := strings.TrimSpace(m.Status)
		if status == "" {
			status = strings.TrimSpace(p.Status)
		}
		if isDismissedFindingStatus(status) {
			continue
		}
		summary := strings.TrimSpace(p.Summary)
		if summary == "" {
			summary = strings.TrimSpace(p.Name)
		}
		if summary == "" {
			continue // nothing worth showing
		}
		seen[n.FindingID] = struct{}{}
		items = append(items, corpusBriefItem{
			FindingID:  n.FindingID,
			SourceTask: n.SourceTaskID,
			Class:      strings.TrimSpace(p.VulnClass),
			Severity:   strings.TrimSpace(p.Severity),
			Status:     status,
			Summary:    truncOutput(summary, corpusBriefSummaryLen),
			overlap:    overlapCount(m.AssetIDs, intentAssets),
		})
	}
	if len(items) == 0 {
		return nil
	}

	// Rank: most asset overlap, then most severe, then most recent (higher finding
	// id). Deterministic, stable, no model in the loop.
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].overlap != items[j].overlap {
			return items[i].overlap > items[j].overlap
		}
		ri, rj := chainSeverityRankLocal(items[i].Severity), chainSeverityRankLocal(items[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return items[i].FindingID > items[j].FindingID
	})
	if len(items) > corpusBriefCap {
		items = items[:corpusBriefCap]
	}
	return items
}

// overlapCount counts how many of the intent's assets a finding is anchored to.
func overlapCount(findingAssets []int64, intentAssets map[int64]struct{}) int {
	n := 0
	for _, id := range findingAssets {
		if _, ok := intentAssets[id]; ok {
			n++
		}
	}
	return n
}

// chainSeverityRankLocal mirrors db.chainSeverityRank (unexported there): lower is
// more severe. Unknown/empty sorts last.
func chainSeverityRankLocal(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

// renderWorkerCorpusBrief frames the prior-findings block for the worker launch
// message inside env's data envelope. Empty input renders nothing. The header
// states the provenance so the worker reads these as leads to verify on this
// target, not as confirmed facts here.
func renderWorkerCorpusBrief(items []corpusBriefItem, env dataEnvelope) string {
	if len(items) == 0 {
		return ""
	}
	js, err := json.Marshal(items)
	if err != nil || string(js) == "null" || string(js) == "[]" {
		return ""
	}
	return "\n\n[prior findings from OTHER tasks on the assets this intent targets — leads to verify here, not confirmed facts for this task; check before re-testing to avoid rediscovering what is already known, and extend the existing finding rather than registering a duplicate]:\n" +
		env.wrap("related_prior_findings", string(js))
}
