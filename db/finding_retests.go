package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const FindingRetestAgentKey = "retester"

// retestNoteSummaryRunes caps the retest summary copied into verification_note.
const retestNoteSummaryRunes = 200

// truncateRunes returns s trimmed to at most n runes, with an ellipsis when cut.
func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

var ErrRetestNotRunning = errors.New("this retest has ended or has not started; please start a new retest from the finding details")

// ErrFindingRemediated is returned by CreateFindingRetest when the finding is
// already fixed or resolved. Retesting exists to drive a finding to that state,
// so once it is there a re-run only burns an agent run — callers skip it.
var ErrFindingRemediated = errors.New("finding is already fixed or resolved; retest skipped")

// FindingRetest is an immutable historical test once its conversation turn ends.
// Snapshot is only loaded for the agent, never sent with the history list.
type FindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id"`
	ConversationID *int64 `json:"conversation_id"`
	Status         string `json:"status"`
	Verdict        string `json:"verdict"`
	// Kind is how the verdict was reached: "agentic" (the LLM retester ran) or
	// "replay" (the byte-replay tier confirmed reproduction). Default "agentic".
	Kind       string          `json:"kind"`
	Notes      string          `json:"notes"`
	Snapshot   json.RawMessage `json:"snapshot,omitempty"`
	Summary    string          `json:"summary"`
	Evidence   string          `json:"evidence"`
	Error      string          `json:"error"`
	CreatedAt  time.Time       `json:"created_at"`
	StartedAt  *time.Time      `json:"started_at"`
	FinishedAt *time.Time      `json:"finished_at"`
}

const retestCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at, kind`

// ActiveFindingRetest is the small status payload polled by the findings list.
// Finding IDs use the same string representation as the findings API.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// PendingRetestConversationIDs lists the conversation ids of retests still queued
// (status 'pending') — ones whose goroutine is parked waiting for a concurrency
// slot and has not begun running. "Cancel pending" cancels these to clear the
// backlog without touching retests that are already running.
func (d *DB) PendingRetestConversationIDs(ctx context.Context) ([]int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT conversation_id FROM finding_retests
	WHERE status='pending' AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RetestQueueCounts returns how many retests are waiting for a slot (pending) and
// how many are mid-run (running), for the Retesting page's queue indicator.
func (d *DB) RetestQueueCounts(ctx context.Context) (pending, running int, err error) {
	err = d.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE status='pending'),
		COUNT(*) FILTER (WHERE status='running')
	FROM finding_retests`).Scan(&pending, &running)
	return pending, running, err
}

// RetestListItem is one row of the global Retesting page: a retest joined with
// the finding it verifies, so the page can render and link without a second call.
type RetestListItem struct {
	ID             int64     `json:"id"`
	FindingID      int64     `json:"finding_id"`
	ConversationID *int64    `json:"conversation_id"`
	Status         string    `json:"status"`
	Verdict        string    `json:"verdict"`
	Kind           string    `json:"kind"`
	CreatedAt      time.Time `json:"created_at"`
	// StartedAt is when the agent (or the replay tier) actually began verifying this
	// retest — set at the pending→running transition, after the run slot is acquired
	// (StartFindingRetest), so it staggers across a bulk run instead of sharing the
	// one enqueue time CreatedAt records. NULL while the retest is still queued.
	StartedAt     *time.Time `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	FindingName   string     `json:"finding_name"`
	VulnClass     string     `json:"vulnclass"`
	Severity      string     `json:"severity"`
	FindingStatus string     `json:"finding_status"`
	TaskID        *int64     `json:"task_id"`
	// RetestCount is how many times the finding has been retested in all — the
	// total finding_retests rows for finding_id, independent of the page's scope
	// and verdict filters, so a heavily re-verified finding reads the same count
	// on every one of its rows and whatever the filters.
	RetestCount int `json:"retest_count"`
}

// RetestMetrics summarizes the retest corpus for the Retesting page, with the
// headline being how much of the still-vulnerable confirmation load the cheap
// replay tier carried versus the agentic retester.
type RetestMetrics struct {
	Completed         int     `json:"completed"`          // sealed with a verdict
	Reproduced        int     `json:"reproduced"`         // completed, verdict=reproduced
	Fixed             int     `json:"fixed"`              // completed, verdict=fixed
	Inconclusive      int     `json:"inconclusive"`       // completed, verdict=inconclusive
	ReplayReproduced  int     `json:"replay_reproduced"`  // reproduced by the replay tier (kind=replay)
	AgenticReproduced int     `json:"agentic_reproduced"` // reproduced by the agentic retester
	ReplayShare       float64 `json:"replay_share"`       // replay_reproduced / reproduced, 0 when none
}

// RetestMetrics aggregates completed retests by verdict and by kind so the UI can
// show the replay tier's contribution. replay only ever seals 'reproduced', so the
// replay share is measured against the reproduced total.
func (d *DB) RetestMetrics(ctx context.Context) (RetestMetrics, error) {
	var m RetestMetrics
	err := d.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE status='completed'),
		COUNT(*) FILTER (WHERE status='completed' AND verdict='reproduced'),
		COUNT(*) FILTER (WHERE status='completed' AND verdict='fixed'),
		COUNT(*) FILTER (WHERE status='completed' AND verdict='inconclusive'),
		COUNT(*) FILTER (WHERE status='completed' AND verdict='reproduced' AND kind='replay')
	FROM finding_retests`).Scan(&m.Completed, &m.Reproduced, &m.Fixed, &m.Inconclusive, &m.ReplayReproduced)
	if err != nil {
		return RetestMetrics{}, err
	}
	m.AgenticReproduced = m.Reproduced - m.ReplayReproduced
	if m.Reproduced > 0 {
		m.ReplayShare = float64(m.ReplayReproduced) / float64(m.Reproduced)
	}
	return m, nil
}

// RetestScope filters the global retest list by run state.
type RetestScope string

const (
	RetestScopeAll    RetestScope = ""
	RetestScopeActive RetestScope = "active"
	RetestScopeDone   RetestScope = "done"
)

// RetestSort names a sortable column of the global retest list.
type RetestSort string

const (
	RetestSortQueue    RetestSort = "queue"   // run-state priority: retesting now, then queued, then the rest (default)
	RetestSortStarted  RetestSort = "started" // when the agent began: started_at, falling back to created_at while queued
	RetestSortFinding  RetestSort = "finding"
	RetestSortSeverity RetestSort = "severity"
	RetestSortRetest   RetestSort = "retest" // run state / verdict
)

// retestOrderBy maps a whitelisted sort column and direction to a safe ORDER BY
// clause. Only fixed column expressions and a constant ASC/DESC are interpolated
// (never request text), so it is injection-free. The retest id is always the
// final tiebreaker so equal rows keep a stable order across pages.
func retestOrderBy(sort RetestSort, asc bool) string {
	dir := "DESC"
	if asc {
		dir = "ASC"
	}
	switch sort {
	case RetestSortFinding:
		return "r.finding_id " + dir + ", r.id " + dir
	case RetestSortSeverity:
		return "CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END " + dir + ", r.id DESC"
	case RetestSortRetest:
		return "r.status " + dir + ", r.verdict " + dir + ", r.id DESC"
	case RetestSortStarted:
		// Sort by when the agent actually began (started_at), not the shared enqueue
		// time, so a bulk run spreads out instead of collapsing onto one instant.
		// Queued rows (started_at NULL) fall back to created_at so they still order.
		return "COALESCE(r.started_at, r.created_at) " + dir + ", r.id " + dir
	default: // RetestSortQueue — the page default. Surface work in flight first:
		// running (retesting now), then pending (queued), then everything else,
		// newest activity first within each group. The run-state priority is fixed
		// regardless of dir (there is no column header to flip it); dir only flips
		// the within-group recency so the toggle still does something predictable.
		return "CASE r.status WHEN 'running' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END ASC, r.created_at " + dir + ", r.id DESC"
	}
}

// retestVerdicts is the whitelist of completed-retest verdicts the Retesting page
// can filter on. A completed retest always carries one of these.
var retestVerdicts = []string{"reproduced", "fixed", "inconclusive"}

// sanitizeHideVerdicts keeps only recognized verdicts, de-duplicated, so the
// values are safe to inline into SQL (see ListFindingRetestsPage).
func sanitizeHideVerdicts(in []string) []string {
	out := []string{}
	for _, want := range retestVerdicts { // iterate the whitelist so output is always a known constant
		for _, v := range in {
			if strings.TrimSpace(v) == want {
				out = append(out, want)
				break
			}
		}
	}
	return out
}

// ListFindingRetestsPage returns every retest joined with its finding, paginated,
// optionally narrowed to active or completed runs, with completed retests of the
// given verdicts hidden, ordered by the given column (defaults newest-started).
// openFindings drops retests whose finding has been remediated (status fixed or
// resolved), matching the Findings severity tiles (FindingStatsForCompany), so the
// page can show only still-open findings rather than every historical retest.
func (d *DB) ListFindingRetestsPage(ctx context.Context, scope RetestScope, sort RetestSort, asc bool, hideVerdicts []string, openFindings bool, page, pageSize int) ([]RetestListItem, int, error) {
	where := ""
	switch scope {
	case RetestScopeActive:
		where = ` WHERE r.status IN ('pending','running')`
	case RetestScopeDone:
		where = ` WHERE r.status NOT IN ('pending','running')`
	}
	// Open-findings-only hides retests of remediated findings (fixed/resolved),
	// the same disposition the Findings tiles exclude (db/findings.go
	// FindingStatsForCompany), so this page reconciles with those counts. The
	// literals are constant (never request text), so inlining is injection-safe,
	// matching the hide-verdicts and retestOrderBy construction below/above.
	// COALESCE keeps an orphaned retest (finding deleted → NULL status) visible,
	// since a missing finding is not a remediated one.
	if openFindings {
		cond := `COALESCE(f.status,'') NOT IN ('fixed','resolved')`
		if where == "" {
			where = " WHERE " + cond
		} else {
			where += " AND " + cond
		}
	}
	// Hide completed retests whose verdict was deselected on the page. Completed
	// retests always carry a verdict, so this never touches pending/running/
	// failed/stopped rows. The values are whitelisted constants (see
	// sanitizeHideVerdicts), so inlining them is injection-safe, matching how
	// retestOrderBy builds SQL from whitelisted inputs.
	if hide := sanitizeHideVerdicts(hideVerdicts); len(hide) > 0 {
		quoted := make([]string, len(hide))
		for i, v := range hide {
			quoted[i] = "'" + v + "'"
		}
		cond := `NOT (r.status = 'completed' AND r.verdict IN (` + strings.Join(quoted, ",") + `))`
		if where == "" {
			where = " WHERE " + cond
		} else {
			where += " AND " + cond
		}
	}
	// The finding join is in both queries so a WHERE on f.* (openFindings) is valid
	// in the count as well as the page; a LEFT JOIN on the finding PK is cheap and
	// does not change the retest row count on its own.
	const joinFindings = ` LEFT JOIN findings f ON f.id = r.finding_id`
	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_retests r`+joinFindings+where).Scan(&total); err != nil {
		return nil, 0, err
	}
	if pageSize <= 0 {
		pageSize = 100
	}
	if page < 1 {
		page = 1
	}
	// retest_count is the finding's all-time retest total (idx_finding_retests_history
	// leads on finding_id, so the correlated count is index-only). It ignores the
	// page's WHERE on purpose — "retested N times" is a property of the finding, not
	// of the filtered view.
	rows, err := d.QueryContext(ctx, `SELECT r.id, r.finding_id, r.conversation_id, r.status, r.verdict, r.kind, r.created_at, r.started_at, r.finished_at,
	COALESCE(f.name,''), COALESCE(f.vulnclass,''), COALESCE(f.severity,''), COALESCE(f.status,''), f.task_id,
	(SELECT COUNT(*) FROM finding_retests fr WHERE fr.finding_id = r.finding_id)
	FROM finding_retests r`+joinFindings+where+`
	ORDER BY `+retestOrderBy(sort, asc)+` LIMIT $1 OFFSET $2`, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []RetestListItem{}
	for rows.Next() {
		var it RetestListItem
		if err := rows.Scan(&it.ID, &it.FindingID, &it.ConversationID, &it.Status, &it.Verdict, &it.Kind,
			&it.CreatedAt, &it.StartedAt, &it.FinishedAt, &it.FindingName, &it.VulnClass, &it.Severity, &it.FindingStatus, &it.TaskID,
			&it.RetestCount); err != nil {
			return nil, 0, err
		}
		items = append(items, it)
	}
	return items, total, rows.Err()
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt, &r.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// RetestResolveItem is one matched finding in the paste-and-retest preview: the
// finding's display fields plus its current retest state, so the UI can show the
// list and pre-select the findings worth (re)launching.
type RetestResolveItem struct {
	ID            int64  `json:"id"`
	RefCode       string `json:"ref_code"`
	Name          string `json:"name"`
	VulnClass     string `json:"vulnclass"`
	Severity      string `json:"severity"`
	FindingStatus string `json:"finding_status"`
	RetestState   string `json:"retest_state"` // none | active | retested
}

// ResolveFindingsForRetest looks up the given finding ids and, for each that
// exists, returns its display fields and retest state (active = a pending/running
// retest; retested = has at least one prior retest; none otherwise). Ids with no
// finding are simply absent from the result, so the caller diffs the input to find
// unmatched references. Order is not guaranteed; the caller re-orders by input.
func (d *DB) ResolveFindingsForRetest(ctx context.Context, ids []int64) ([]RetestResolveItem, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT f.id,
		COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized') AS name,
		COALESCE(f.vulnclass,''), COALESCE(f.severity,''), COALESCE(f.status,''),
		EXISTS(SELECT 1 FROM finding_retests r WHERE r.finding_id=f.id AND r.status IN ('pending','running')) AS active,
		EXISTS(SELECT 1 FROM finding_retests r WHERE r.finding_id=f.id) AS any_retest
	FROM findings f WHERE f.id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RetestResolveItem{}
	for rows.Next() {
		var it RetestResolveItem
		var active, anyRetest bool
		if err := rows.Scan(&it.ID, &it.Name, &it.VulnClass, &it.Severity, &it.FindingStatus, &active, &anyRetest); err != nil {
			return nil, err
		}
		it.RefCode = fmt.Sprintf("ARTEX-F-%06d", it.ID)
		switch {
		case active:
			it.RetestState = "active"
		case anyRetest:
			it.RetestState = "retested"
		default:
			it.RetestState = "none"
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// CreateFindingRetest atomically snapshots the source, creates its conversation
// and persists the first message. A finding row lock deduplicates simultaneous
// clicks across clients; an existing active run is returned without dispatching.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	var title string
	var status string
	var snapshot []byte
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'), f.status,
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &status, &snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	// A finding that is already fixed or resolved has reached the goal of retesting;
	// re-running one only burns an agent run. Skip it (the row is locked above, so
	// this races cleanly against a concurrent status change).
	if status == FindingFixed || status == FindingResolved {
		return nil, nil, false, ErrFindingRemediated
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	// A retest never gates on target approval (target_gate=false), regardless of
	// the finding's task setting. A retest only re-verifies a finding whose target
	// was already operator-approved when the finding was produced, so re-asking per
	// retest adds no safety — it just blocks verification at scale: the agent gets
	// approval_pending, cannot reach the target, and the run lands "inconclusive".
	// Pins are never copied: a pin belongs to the scope it was approved in.
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,target_gate) VALUES ($1,$2,false) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("Retest #%d · %s", findingID, title)))
	if err != nil {
		return nil, nil, false, err
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Please retest vulnerability #%d", findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

func (r *FindingRetest) InitialMessage() string {
	msg := fmt.Sprintf("Please retest vulnerability #%d. First call get_finding_retest_context to read the original evidence and constraints associated with this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the conclusion.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this retest:\n" + r.Notes
	}
	return msg
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	rows, err := d.Query(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

// FailPendingRetestForConversation seals a conversation's unfinished retest when
// the runner could not even load it — the retest ID is unknown on that path, so
// the conversation ID is the only handle. Without it a transient read error
// leaves the row 'pending' forever: the findings list keeps showing "retesting"
// and every later retest launch is deduped against a run that is not happening,
// with only a process restart (RecoverFindingRetests) able to clear it.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult never accepts a finding ID: ownership comes from the
// runtime conversation. Identical retries are safe; a second verdict is refused.
func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	if verdict != "reproduced" && verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("verdict must be reproduced / fixed / inconclusive")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; when the result cannot be confirmed, describe the actual checks and the blocking reason")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("retest conclusion is too long (summary ≤ 16KB, evidence ≤ 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

// SetFindingRetestKind records how the running retest reached its verdict
// ("agentic" or "replay"), keyed by the runtime conversation like the result.
// Best-effort labelling: a miss (already sealed, deleted) is not an error.
func (d *DB) SetFindingRetestKind(ctx context.Context, conversationID int64, kind string) error {
	if kind != "agentic" && kind != "replay" {
		return errors.New("retest kind must be agentic or replay")
	}
	_, err := d.ExecContext(ctx, `UPDATE finding_retests SET kind=$2 WHERE conversation_id=$1 AND status='running'`, conversationID, kind)
	return err
}

// FinishFindingRetest seals the result. Cancellation/failure takes precedence
// over a staged verdict so an interrupted test cannot appear successfully fixed.
// Only a newly completed fixed verdict updates triage, in the same transaction.
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before the retest, matching creation and cascading deletion.
	var findingID int64
	err = tx.QueryRow(`SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Finding/retest already deleted.
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict, summary string
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the retest conclusion; please review the conversation and retest again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,summary`, id, status, reason).Scan(&finalStatus, &verdict, &summary)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return err
	}
	// A completed reproduced/fixed retest is an independent proof: it upgrades the
	// machine verification state, but only from unverified / not_assessed / blocked.
	// A verified finding keeps its POE level and note. An inconclusive, failed or
	// stopped retest never downgrades anything; its verdict stays in finding_retests.
	// The human disposition (status) is not touched here.
	if finalStatus == "completed" && (verdict == "reproduced" || verdict == "fixed") {
		note := fmt.Sprintf("retest #%d: %s — %s", id, verdict, truncateRunes(summary, retestNoteSummaryRunes))
		if _, err := tx.Exec(`UPDATE findings SET verification_status='verified', verification_note=$2
			WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')`, findingID, note); err != nil {
			return err
		}
	}
	if finalStatus == "completed" && verdict == "fixed" {
		// Go through the notifying version, sharing the same semantics as a
		// manual status change on the details page.
		//
		// This used to be a bare UPDATE: when a retest verdict was "Fixed" the
		// status did change, but channels configured with on_status_change never
		// got a push — the status changed silently in the UI and operators only
		// found out by opening the platform. The status update and the push
		// event must be persisted together; SetFindingStatusTx internally
		// handles details like "do not register when the status is unchanged".
		// context.Background() is used: this whole function is the old ctx-free
		// style (d.Begin()/tx.QueryRow/tx.Exec) with no cancellation signal to
		// pass; bolting on a ctx parameter would drag in server-side call sites
		// and several tests, beyond the scope of this change.
		if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFixed); err != nil {
			return err
		}
		// A proven fix also moves the finding into the report workflow when it has
		// not entered it yet: mark it Submitted. A finding already submitted,
		// accepted, rejected or marked duplicate keeps that later stage — the
		// retest never downgrades the report state. This writes report_state
		// directly (not via setFindingReportStateTx) so the path stays independent
		// of that helper's signature, and mirrors the new stage into the
		// originating exploration node exactly as the helper would.
		var reportState string
		if err := tx.QueryRow(`SELECT COALESCE(report_state,'none') FROM findings WHERE id=$1`, findingID).Scan(&reportState); err != nil {
			return err
		}
		if reportState == FindingReportNone {
			var nodeID sql.NullInt64
			if err := tx.QueryRow(`UPDATE findings SET report_state=$2 WHERE id=$1 RETURNING node_id`, findingID, FindingReportSubmitted).Scan(&nodeID); err != nil {
				return err
			}
			if nodeID.Valid {
				if _, err := tx.Exec(`UPDATE exploration_nodes
				SET payload = jsonb_set(payload, '{report_state}', to_jsonb($1::text))
				WHERE id = $2`, FindingReportSubmitted, nodeID.Int64); err != nil {
					return err
				}
			}
		}
		// A proven fix retires any live WAFIR virtual-patch rule for this finding:
		// the vulnerability it mitigated is now remediated. The signed rule document
		// is left untouched (retirement is ARTEX-side metadata) and the finding's
		// ref_code records which remediation retired it. Runs in the same tx as the
		// status transition so the two can never diverge. A no-op when the finding has
		// no WAFIR rule (the common case) or WAFIR generation was never enabled.
		if _, err := retireWAFIRRules(tx, findingID, FindingRefCode(findingID)); err != nil {
			return err
		}
	}
	if finalStatus == "completed" {
		if err := syncLessonsForFindingTx(context.Background(), tx, findingID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (d *DB) RecoverFindingRetests() error {
	_, err := d.Exec(`UPDATE finding_retests SET status='stopped', error='Server restarted; the retest was interrupted, please start it again', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}
