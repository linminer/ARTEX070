package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

// retestListDTO is a global-retest-list row with the finding's display reference
// formatted in (ARTEX-F-NNNNNN), computed from the finding id so it does not
// depend on the stored ref_code column.
type retestListDTO struct {
	db.RetestListItem
	RefCode string `json:"ref_code"`
}

// listRetests powers the tier-1 Retesting page: every retest across all tasks,
// optionally narrowed by ?scope=active|done, sorted by ?sort + ?dir (defaults to
// run-state priority: retesting now, then queued, then the rest), paginated.
func (s *Server) listRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	page := findingPaginationParam(q.Get("page"), 1, 0)
	limit := findingPaginationParam(q.Get("limit"), 100, 500)
	scope := db.RetestScope(q.Get("scope"))
	switch scope {
	case db.RetestScopeAll, db.RetestScopeActive, db.RetestScopeDone:
	default:
		scope = db.RetestScopeAll
	}
	sort := db.RetestSort(q.Get("sort"))
	switch sort {
	case db.RetestSortQueue, db.RetestSortStarted, db.RetestSortFinding, db.RetestSortSeverity, db.RetestSortRetest:
	default:
		sort = db.RetestSortQueue
	}
	asc := q.Get("dir") == "asc"
	// Completed retests of these verdicts are hidden (comma-separated:
	// reproduced,fixed,inconclusive). Unknown values are ignored by the DB layer.
	var hideVerdicts []string
	if hv := strings.TrimSpace(q.Get("hide_verdicts")); hv != "" {
		hideVerdicts = strings.Split(hv, ",")
	}
	// finding=open narrows to still-open findings (hides remediated fixed/resolved),
	// so the page can reconcile with the Findings severity tiles.
	openFindings := q.Get("finding") == "open"
	items, total, err := pg.ListFindingRetestsPage(r.Context(), scope, sort, asc, hideVerdicts, openFindings, page, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]retestListDTO, 0, len(items))
	for _, it := range items {
		out = append(out, retestListDTO{RetestListItem: it, RefCode: fmt.Sprintf("ARTEX-F-%06d", it.FindingID)})
	}
	// Corpus-wide metrics (not page-scoped) so the page header can show the replay
	// tier's contribution. A failure here must not sink the list.
	metrics, err := pg.RetestMetrics(r.Context())
	if err != nil {
		log.Printf("[retests] metrics: %v", err)
	}
	writeJSON(w, 200, map[string]any{"items": s.maybeRedactRetestList(out), "total": total, "page": page, "page_size": limit, "queue": s.retestQueueStatus(r.Context(), pg), "metrics": metrics})
}

// retestQueueStatus is the live queue state the Retesting page renders its
// controls from: whether the gate is paused, how many retests are waiting for a
// slot (pending) vs mid-run (running), and the current concurrency limit.
func (s *Server) retestQueueStatus(ctx context.Context, pg *db.DB) map[string]any {
	pending, running := 0, 0
	if pg != nil {
		if p, r, err := pg.RetestQueueCounts(ctx); err == nil {
			pending, running = p, r
		}
	}
	paused, limit := false, 0
	if s.retestSem != nil {
		paused = s.retestSem.isPaused()
		limit = s.retestSem.currentLimit()
	}
	return map[string]any{"paused": paused, "pending": pending, "running": running, "limit": limit}
}

// pauseRetestQueue holds back new retest starts; in-flight runs drain and queued
// ones stay pending until resume. Idempotent.
func (s *Server) pauseRetestQueue(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if s.retestSem != nil {
		s.retestSem.pause()
	}
	writeJSON(w, 200, s.retestQueueStatus(r.Context(), pg))
}

// resumeRetestQueue lifts a pause so queued retests can start again. Idempotent.
func (s *Server) resumeRetestQueue(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if s.retestSem != nil {
		s.retestSem.resume()
	}
	writeJSON(w, 200, s.retestQueueStatus(r.Context(), pg))
}

// cancelPendingRetests aborts every queued (pending) retest before it starts, to
// clear a backlog. Running retests are left alone. Each cancelled run seals its
// own pending row as 'stopped' via the conversation turn's defer.
func (s *Server) cancelPendingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	convIDs, err := pg.PendingRetestConversationIDs(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Snapshot the live cancel funcs under the lock, then cancel outside it.
	s.chatMu.Lock()
	cancels := make([]context.CancelCauseFunc, 0, len(convIDs))
	for _, cid := range convIDs {
		if cancel := s.chatCancel[s.convBusyKey(cid)]; cancel != nil {
			cancels = append(cancels, cancel)
		}
	}
	s.chatMu.Unlock()
	for _, cancel := range cancels {
		cancel(agent.AbortChatStoppedByUser)
	}
	writeJSON(w, 200, map[string]any{"cancelled": len(cancels), "queue": s.retestQueueStatus(r.Context(), pg)})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": s.maybeRedactRetests(items)})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest notes are limited to 4000 characters")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	// A finding that is already fixed or resolved has reached the goal of retesting;
	// re-running one only burns an agent run. Report it as a no-op, not an error.
	if f.Status == db.FindingFixed || f.Status == db.FindingResolved {
		writeJSON(w, 200, map[string]any{"retest": nil, "created": false, "skipped": "remediated"})
		return
	}
	if code, msg := s.retestLaunchPreflight(pg); code != 0 {
		writeErr(w, code, msg)
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if errors.Is(err, db.ErrFindingRemediated) {
		writeJSON(w, 200, map[string]any{"retest": nil, "created": false, "skipped": "remediated"})
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		s.launchRetestRun(conv, retest, f.Severity)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// retestLaunchPreflight verifies the retest agent is configured well enough to
// launch a run: the agent exists and is enabled, both retest tools are enabled and
// bound to it, and a chat agent resolves for it. It returns (0, "") when ready, or
// an HTTP status + message so single and batch launches report the same failures.
func (s *Server) retestLaunchPreflight(pg *db.DB) (int, string) {
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		return 500, err.Error()
	}
	if a == nil || !a.Enabled {
		return 409, "the vulnerability retest agent does not exist or is not enabled; configure retester under Agent management"
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			return 500, err.Error()
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			return 409, "enable and bind the tool for the retest agent: " + key
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		return 503, s.chatUnavailableReason()
	}
	return 0, ""
}

// launchRetestRun dispatches the agent run for a freshly-created retest (caller has
// confirmed created==true, so conv is non-nil). severity sets the queue priority.
func (s *Server) launchRetestRun(conv *db.Conversation, retest *db.FindingRetest, severity string) {
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.runRetestConversation(conv, retest.InitialMessage(), busyKey, severity)
}

// Caps for the paste-and-retest flow: bound the work a single messy paste can
// trigger (resolve scans text; batch launches agent runs).
const (
	maxRetestPasteBytes  = 100_000 // raw paste scanned for references
	maxRetestPasteTokens = 1000    // distinct references extracted
	maxBatchRetest       = 200     // findings launched in one batch
)

// findingRefToken matches either a ref code (ARTEX-F-123, case-insensitive) or a
// bare run of digits, so a messy paste (email body, spreadsheet column) still
// yields the finding references embedded in it. The ref-code alternative is tried
// first so its numeric suffix is not also emitted as a separate bare-number token.
var findingRefToken = regexp.MustCompile(`(?i)ARTEX-F-\d+|\d+`)

// extractFindingRefs pulls candidate finding references out of arbitrary pasted
// text, de-duplicated case-insensitively in first-seen order and capped. It is a
// pure scan and does not check that any finding exists.
func extractFindingRefs(text string) []string {
	if len(text) > maxRetestPasteBytes {
		text = text[:maxRetestPasteBytes]
	}
	raw := findingRefToken.FindAllString(text, -1)
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, tok := range raw {
		key := strings.ToUpper(tok)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, tok)
		if len(out) >= maxRetestPasteTokens {
			break
		}
	}
	return out
}

// resolveRetestRefs (read-only) extracts finding references from a pasted blob,
// resolves the ones that name an existing finding, and returns them with their
// current retest state for operator review before any run is launched. References
// that parse but name no finding, and tokens that do not parse, come back under
// unmatched so the operator can see what to fix.
func (s *Server) resolveRetestRefs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	seen := make(map[int64]bool)
	rawByID := make(map[int64]string)
	var ids []int64
	unmatched := []string{}
	duplicates := 0
	for _, tok := range extractFindingRefs(req.Text) {
		id, ok := db.ParseFindingRef(tok)
		if !ok {
			unmatched = append(unmatched, tok)
			continue
		}
		if seen[id] {
			duplicates++
			continue
		}
		seen[id] = true
		rawByID[id] = tok
		ids = append(ids, id)
	}
	items, err := pg.ResolveFindingsForRetest(r.Context(), ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	found := make(map[int64]db.RetestResolveItem, len(items))
	for _, it := range items {
		found[it.ID] = it
	}
	matched := make([]db.RetestResolveItem, 0, len(items))
	for _, id := range ids {
		if it, ok := found[id]; ok {
			matched = append(matched, it)
		} else {
			unmatched = append(unmatched, rawByID[id])
		}
	}
	writeJSON(w, 200, map[string]any{"matched": s.maybeRedactResolveItems(matched), "unmatched": unmatched, "duplicates": duplicates})
}

// batchRetestResult is one finding's outcome in a batch launch.
type batchRetestResult struct {
	FindingID int64  `json:"finding_id"`
	RefCode   string `json:"ref_code"`
	Outcome   string `json:"outcome"` // started | already_active | skipped_remediated | not_found | error
	Error     string `json:"error,omitempty"`
}

// batchStartRetests launches a proper per-finding retest for each confirmed finding
// id — the same path as the single-finding endpoint and the Findings-page selection,
// so linkage to the original finding is preserved and no new Task is minted. The
// agent/tool/chat preflight runs once for the whole batch; each finding is then
// deduplicated against any active retest (already_active) by CreateFindingRetest.
func (s *Server) batchStartRetests(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FindingIDs []int64 `json:"finding_ids"`
		Notes      string  `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest notes are limited to 4000 characters")
		return
	}
	ids := normalizeFindingIDs(req.FindingIDs, maxBatchRetest)
	if len(ids) == 0 {
		writeErr(w, 400, "no finding ids")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if code, msg := s.retestLaunchPreflight(pg); code != 0 {
		writeErr(w, code, msg)
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	results, counts, members := s.enqueueRetests(r.Context(), pg, ids, req.Notes)
	// Record the launch as a tracked batch so the operator can watch this exact
	// set to completion and export its tested findings. A paste that started
	// nothing (all skipped/not-found) creates no batch. A batch-write failure must
	// not sink the launch — the retests are already running — so it is logged, and
	// batch_id comes back 0.
	var batchID int64
	if len(members) > 0 {
		var err error
		if batchID, err = pg.CreateRetestBatch(r.Context(), req.Notes, members); err != nil {
			log.Printf("[retests] create batch: %v", err)
		}
	}
	writeJSON(w, 200, map[string]any{
		"results":        results,
		"started":        counts.Started,
		"already_active": counts.AlreadyActive,
		"not_found":      counts.NotFound,
		"failed":         counts.Failed,
		"skipped":        counts.Skipped,
		"batch_id":       batchID,
	})
}

// batchRetestCounts aggregates the per-finding outcomes of an enqueue pass.
type batchRetestCounts struct {
	Started, AlreadyActive, NotFound, Failed, Skipped int
}

// enqueueRetests creates (or reuses) a retest for each finding id in order, launching
// freshly created ones, and returns the per-finding outcomes, the aggregate counts, and
// the batch members (one per finding actually being retested — freshly started or already
// in progress; skipped/not-found refs are not members). A fixed/resolved finding is
// skipped rather than burning an agent run. The caller handles preflight and batch
// creation. Shared by the paste batch and the credential-dependency retest-chain action.
func (s *Server) enqueueRetests(ctx context.Context, pg *db.DB, ids []int64, notes string) ([]batchRetestResult, batchRetestCounts, []db.RetestBatchMemberInput) {
	results := make([]batchRetestResult, 0, len(ids))
	var counts batchRetestCounts
	members := make([]db.RetestBatchMemberInput, 0, len(ids))
	for _, id := range ids {
		res := batchRetestResult{FindingID: id, RefCode: fmt.Sprintf("ARTEX-F-%06d", id)}
		f, err := pg.GetFinding(id)
		if err != nil {
			res.Outcome, res.Error = "error", err.Error()
			counts.Failed++
			results = append(results, res)
			continue
		}
		if f == nil {
			res.Outcome = "not_found"
			counts.NotFound++
			results = append(results, res)
			continue
		}
		if f.Status == db.FindingFixed || f.Status == db.FindingResolved {
			res.Outcome = "skipped_remediated"
			counts.Skipped++
			results = append(results, res)
			continue
		}
		retest, conv, created, err := pg.CreateFindingRetest(ctx, id, notes)
		if errors.Is(err, sql.ErrNoRows) {
			res.Outcome = "not_found"
			counts.NotFound++
			results = append(results, res)
			continue
		}
		if errors.Is(err, db.ErrFindingRemediated) {
			res.Outcome = "skipped_remediated"
			counts.Skipped++
			results = append(results, res)
			continue
		}
		if err != nil {
			res.Outcome, res.Error = "error", err.Error()
			counts.Failed++
			results = append(results, res)
			continue
		}
		if created {
			s.launchRetestRun(conv, retest, f.Severity)
			res.Outcome = "started"
			counts.Started++
		} else {
			res.Outcome = "already_active"
			counts.AlreadyActive++
		}
		if retest != nil {
			members = append(members, db.RetestBatchMemberInput{FindingID: id, RetestID: retest.ID})
		}
		results = append(results, res)
	}
	return results, counts, members
}

// chainRetestOrder turns a nearest-first credential-dependency chain into the retest
// enqueue order: deepest source first … direct source … then the leaf finding itself.
// The resolver returns sources nearest-first, so it is walked in reverse and the leaf
// appended last; normalizeFindingIDs dedups first-seen and caps. The resolver excludes
// the leaf from its own sources, so the append is the leaf's only occurrence.
func chainRetestOrder(chain []db.CredentialChainNode, leafID int64) []int64 {
	ordered := make([]int64, 0, len(chain)+1)
	for i := len(chain) - 1; i >= 0; i-- {
		ordered = append(ordered, chain[i].FindingID)
	}
	ordered = append(ordered, leafID)
	return normalizeFindingIDs(ordered, maxBatchRetest)
}

// retestChain is the explicit, dependency-ordered credential retest-chain action for a
// finding: it resolves the transitive credential-source chain (Phase C-1) and enqueues a
// retest for every source, deepest first, then the finding itself, as one tracked batch —
// so the operator retests "from the beginning of the chain" in a single action.
// Retesting a source is a normal replay ("is the mint or leak still live?"), and the
// per-finding conditioning from C-1 lets each leaf read its source's state. It has a
// visible blast radius (it retests other findings), so it is a deliberate action, not the
// default retest, and is bounded by the resolver's depth cap, cycle-safety, and the
// per-finding dedup CreateFindingRetest already enforces. It never auto-verdicts a
// finding. It also surfaces the finding's same-class DEPENDENTS as suggestions (not
// enqueued): if this finding proves fixed, those are the downstream findings to retest
// next — the "down" direction, kept a suggestion so no finding is mutated by surprise.
func (s *Server) retestChain(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest notes are limited to 4000 characters")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	chain, err := pg.CredentialDependencyChain(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ordered := chainRetestOrder(chain, id)

	if code, msg := s.retestLaunchPreflight(pg); code != 0 {
		writeErr(w, code, msg)
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	results, counts, members := s.enqueueRetests(r.Context(), pg, ordered, req.Notes)
	var batchID int64
	if len(members) > 0 {
		if batchID, err = pg.CreateRetestBatch(r.Context(), req.Notes, members); err != nil {
			log.Printf("[retests] create chain batch: %v", err)
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"finding_id":           id,
		"chain_depth":          len(chain),
		"results":              results,
		"started":              counts.Started,
		"already_active":       counts.AlreadyActive,
		"not_found":            counts.NotFound,
		"failed":               counts.Failed,
		"skipped":              counts.Skipped,
		"batch_id":             batchID,
		"suggested_dependents": s.credentialDependentSuggestions(id),
	})
}

// credentialDependentSuggestions is the read-only "down" view for the retest-chain
// response: the finding's same-class dependents, which are the downstream findings worth
// retesting if this finding proves fixed. It enqueues nothing and never changes a
// verdict. Best-effort: a query error yields no suggestions rather than failing the
// action, whose retests are already launched.
func (s *Server) credentialDependentSuggestions(findingID int64) []map[string]any {
	deps, err := s.m.pg.CredentialDependentsOf(findingID)
	if err != nil {
		log.Printf("[retests] credential dependents of %d: %v", findingID, err)
		return nil
	}
	out := make([]map[string]any, 0, len(deps))
	for _, d := range deps {
		item := map[string]any{
			"finding_id":     d.DependentFindingID,
			"ref_code":       fmt.Sprintf("ARTEX-F-%06d", d.DependentFindingID),
			"name":           d.Name,
			"current_status": d.Status,
		}
		if d.Typed {
			item["credential_class"] = d.CredentialClass
			item["basis"] = "typed credential edge (LLM chain reasoner)"
		} else {
			item["basis"] = "heuristic: this finding is a working-credentials source (class unknown)"
		}
		out = append(out, item)
	}
	return out
}

// retestBatchMemberDTO adds the finding's display reference (ARTEX-F-NNNNNN,
// computed from the finding id) to a tracked-batch member.
type retestBatchMemberDTO struct {
	db.RetestBatchMember
	RefCode string `json:"ref_code"`
}

// retestBatchDTO is a tracked batch with its members' ref codes resolved. It
// shadows the embedded Members with the ref-coded slice (the embedded one is
// cleared so only this slice serializes).
type retestBatchDTO struct {
	db.RetestBatch
	Members []retestBatchMemberDTO `json:"members"`
}

// listRetestBatches returns the tracked paste-and-retest batches, newest first,
// with per-member progress. In redacted mode each member's finding name is masked.
func (s *Server) listRetestBatches(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	batches, err := pg.ListRetestBatches(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]retestBatchDTO, 0, len(batches))
	for _, b := range batches {
		members := make([]retestBatchMemberDTO, 0, len(b.Members))
		for _, m := range b.Members {
			members = append(members, retestBatchMemberDTO{RetestBatchMember: m, RefCode: fmt.Sprintf("ARTEX-F-%06d", m.FindingID)})
		}
		b.Members = nil // only the ref-coded slice below is serialized
		out = append(out, retestBatchDTO{RetestBatch: b, Members: members})
	}
	writeJSON(w, 200, map[string]any{"batches": s.maybeRedactRetestBatches(out)})
}

// deleteRetestBatch dismisses a tracked batch (its membership rows cascade away);
// the retests and findings it referenced are untouched.
func (s *Server) deleteRetestBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad batch id")
		return
	}
	if err := pg.DeleteRetestBatch(r.Context(), id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the vulnerability evidence snapshot, retest status, supplementary notes, and current task constraints associated with the current retest session. No parameters; only the current session can be read.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("the current session is not associated with a retest record; start a retest from the finding details"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				// The recorded proof traffic (when the finding carries any) is the exact
				// request(s) that proved it, so the retester can replay the PoC as its
				// first step rather than reconstructing it from prose. Best-effort: a
				// load error yields no proof_traffic rather than failing the context read.
				result := map[string]any{
					"retest":              r,
					"current_constraints": constraints,
					"proof_traffic":       s.retestProofTraffic(ctx, r.FindingID),
				}
				if cd := s.retestCredentialDependency(r.FindingID); cd != nil {
					result["credential_dependency"] = cd
				}
				return jsonResult(result)
			}),
		wrTool("record_finding_retest_result", "Save the single conclusion for the current retest session; the original vulnerability evidence and report stay unchanged. When the session ends successfully with a fixed verdict, the system automatically sets the vulnerability status to Fixed; other verdicts keep the original status. Evidence from this actual check is required; when it cannot be confirmed, state the blocking reason. Include negative_control for reproduced and fixed verdicts to record the equivalent benign/baseline check.",
			objSchema(map[string]any{
				"verdict":          map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":          strParam("summary of this retest conclusion"),
				"evidence":         strParam("Markdown: actual steps, observations, comparisons, and basis for the conclusion of this run; if unconfirmable, list what was checked and the blocking reason"),
				"negative_control": strParam("optional (recommended for reproduced/fixed): exact equivalent benign/control request or command and its observed output distinguishing the vulnerability from a generic error or static response (max 4000 chars)"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict         string `json:"verdict"`
					Summary         string `json:"summary"`
					Evidence        string `json:"evidence"`
					NegativeControl string `json:"negative_control"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if strings.TrimSpace(a.Evidence) == "" {
					return actool.Errorf("evidence is required"), nil
				}
				neg := strings.TrimSpace(a.NegativeControl)
				if len([]rune(neg)) > 4000 {
					return actool.Errorf("negative_control exceeds maximum length of 4000 characters"), nil
				}
				evidence := a.Evidence
				if neg != "" {
					evidence = strings.TrimRight(evidence, "\r\n") + "\n\n### Equivalent negative control\n" + neg
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"saved":                     true,
					"verdict":                   a.Verdict,
					"negative_control_recorded": neg != "",
				})
			}),
	}
}

// retestCredentialDependency assembles the credential-dependency view for the retest
// context: whether the finding under test is the TARGET of a credential dependency — an
// upstream finding supplies the credential (token/cookie/key) its exploit authenticated
// with — plus, for the "up" direction (Phase C), the transitive chain of those sources
// with each source's CURRENT state (disposition, machine verification, latest sealed
// retest verdict). The retester needs this on two counts: (Rung 0) a replay that merely
// re-sends the originally captured or minted credential does NOT prove the finding is
// still exploitable, because the credential is often never revoked even after the vector
// that minted it is fixed; and (Rung 1) it can condition on the source's state —
// retesting a source is a normal replay ("is the mint still live?"), so a source already
// fixed is evidence the minting vector is gone while a source still reproduced means the
// precondition is live. Returns nil when the finding depends on no credential source (the
// field is then omitted). Best-effort: a query error drops the block rather than failing
// the whole context read.
func (s *Server) retestCredentialDependency(findingID int64) map[string]any {
	chain, err := s.m.pg.CredentialDependencyChain(findingID)
	if err != nil {
		log.Printf("[retest %d] credential dependency chain: %v", findingID, err)
		return nil
	}
	if len(chain) == 0 {
		return nil
	}
	sources := make([]map[string]any, 0, len(chain))
	for _, n := range chain {
		item := map[string]any{
			"source_finding_id": n.FindingID,
			"name":              n.Name,
			"depth":             n.Depth,
			"current_status":    n.Status,
		}
		if n.Typed {
			item["credential_class"] = n.CredentialClass
			item["basis"] = "typed credential edge (LLM chain reasoner)"
		} else {
			item["basis"] = "heuristic: upstream working-credentials finding (class unknown)"
		}
		if n.VerificationStatus != "" {
			item["verification_status"] = n.VerificationStatus
		}
		if n.LatestVerdict != "" {
			item["latest_retest_verdict"] = n.LatestVerdict
		}
		if n.Confidence != nil {
			item["confidence"] = *n.Confidence
		}
		sources = append(sources, item)
	}
	return map[string]any{
		"is_credential_dependent": true,
		"guidance":                "This finding's exploit authenticated with a credential (token, cookie, or key) that an upstream finding supplies; `sources` lists those upstream findings nearest-first (depth 1 is a direct source) with their current state. Two rules apply. (1) Do not seal `reproduced` on a reproduction that merely re-sent the originally captured or minted credential — that token may never have been revoked even though the vector that minted or leaked it is fixed. (2) Condition on each source's current state: a source itself already `fixed` or verified-remediated is evidence the credential-minting vector is gone, so lean `fixed` even if a stale token still appears to work; a source still `reproduced` means the precondition is live, so test this finding directly. Retesting the source first is a normal replay and the surest way to resolve this; when neither can be established, record `inconclusive` and name the source that must be retested.",
		"sources":                 sources,
	}
}

// Caps for the proof-traffic view returned by get_finding_retest_context. These
// bound the context the retester reads; they do not affect the replay-first tier,
// which loads the full recorded body from the evidence store at send time.
const (
	retestCtxMaxBindings = 12       // at most this many bound exchanges surfaced
	retestCtxMaxReqBody  = 32 << 10 // request body bytes included inline (then truncated)
	retestCtxMaxRespHead = 2 << 10  // recorded response-header bytes included
)

// retestProofTraffic returns a compact, replay-ready view of a finding's bound
// traffic evidence: for each binding, the role, the exact proof request (method,
// URL, headers, and a capped body) and the response it originally produced (status
// and length), so the retester can re-send the PoC as its first step instead of
// reconstructing it from prose. Returns nil when the finding carries no bound
// traffic. Best-effort: any load error yields nil rather than failing the context
// read, bodies are capped, and a non-text (binary) body is summarized, not dumped.
func (s *Server) retestProofTraffic(ctx context.Context, findingID int64) []map[string]any {
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil || ft == nil || len(ft.Bindings) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(ft.Bindings))
	for i, b := range ft.Bindings {
		if i >= retestCtxMaxBindings {
			break
		}
		snap := b.Snapshot
		resp := map[string]any{"status": snap.Status, "length": snap.RespLen}
		if snap.ContentType != "" {
			resp["content_type"] = snap.ContentType
		}
		if head := truncateForContext(snap.RespHead, retestCtxMaxRespHead); head != "" {
			resp["headers"] = head
		}
		item := map[string]any{
			"role":              b.Role,
			"method":            snap.Method,
			"url":               snap.URL,
			"request_headers":   snap.ReqHead,
			"request_body_len":  snap.ReqLen,
			"recorded_response": resp,
		}
		if b.Note != "" {
			item["note"] = b.Note
		}
		if snap.ReqLen > 0 {
			if body, truncated, binary := s.openRetestReqBody(snap); binary {
				item["request_body"] = fmt.Sprintf("(binary body, %d bytes — load from evidence if you need it)", snap.ReqLen)
			} else if body != "" {
				item["request_body"] = body
				if truncated {
					item["request_body_truncated"] = true
				}
			}
		}
		out = append(out, item)
	}
	return out
}

// openRetestReqBody loads the recorded proof request body for the context view,
// capped at retestCtxMaxReqBody. It reports binary=true for a non-UTF-8 body (so
// the caller summarizes it instead of dumping raw bytes) and truncated=true when
// the body was longer than the cap. A load error returns empty, non-binary.
func (s *Server) openRetestReqBody(snap db.TrafficEvidenceSnapshot) (body string, truncated, binary bool) {
	f, _, err := s.evidenceStore().OpenBody(snap, "request")
	if err != nil {
		return "", false, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, retestCtxMaxReqBody+1))
	if err != nil || len(raw) == 0 {
		return "", false, false
	}
	if len(raw) > retestCtxMaxReqBody {
		raw = raw[:retestCtxMaxReqBody]
		truncated = true
	}
	if !utf8.Valid(raw) {
		return "", false, true
	}
	return string(raw), truncated, false
}

// truncateForContext caps a string to max bytes on a valid-UTF-8 boundary, adding
// a marker when it cut. Empty in, empty out.
func truncateForContext(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "\n…(truncated)"
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
		if t.Name() == "record_finding_retest_result" {
			s.upgradeFindingRetestResultSchema(schema)
		}
	}
	s.upgradeRetesterPrompt()
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'Vulnerability Retest','Started manually from finding details; reads the original evidence and saves an independent retest conclusion.','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
	}
}

// upgradeFindingRetestResultSchema adds optional properties introduced after
// initial seeding (such as negative_control) to existing databases without
// overwriting operator customizations.
func (s *Server) upgradeFindingRetestResultSchema(raw []byte) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(obj["properties"], &properties); err != nil {
		return
	}
	prop := properties["negative_control"]
	if len(prop) == 0 {
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties','negative_control'],$1::jsonb,true),updated_at=now()
WHERE key='record_finding_retest_result' AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? 'negative_control')`, string(prop)); err != nil {
		log.Printf("[retest] upgrade record_finding_retest_result.negative_control: %v", err)
	}
}

// upgradeRetesterPrompt refreshes the built-in retester instructions on existing
// installs, replacing a still-default seeded prompt with the current default text.
// It never touches a prompt an operator has edited: it matches only the system seed
// (updated_by='system', note='built-in default') whose text is a known earlier
// default, so a customized prompt — and an already-current one — are both left as is.
func (s *Server) upgradeRetesterPrompt() {
	for _, prior := range agent.RetesterPriorDefaults {
		if prior == agent.RetesterDefaultPrompt {
			continue
		}
		if _, err := s.m.pg.Exec(`UPDATE agent_prompts SET template_text=$1
WHERE id=(SELECT current_prompt_id FROM agents WHERE key=$2)
  AND updated_by='system' AND note='built-in default' AND template_text=$3`,
			agent.RetesterDefaultPrompt, db.FindingRetestAgentKey, prior); err != nil {
			log.Printf("[retest] upgrade retester prompt: %v", err)
			return
		}
	}
}
