package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// DecidedByTurbo is the actor class of a decision taken for a task in Turbo
// mode: the request was accepted automatically, no operator clicked. It is
// written by the two functions of this file only, never from a request.
const DecidedByTurbo = "turbo"

// ErrTurboNotApplied reports a request Turbo did not decide: its task is not in
// Turbo mode (or no longer is), the request belongs to no task, or it is one
// only an operator decides. The request is left exactly as it was.
var ErrTurboNotApplied = errors.New("turbo does not decide this request")

// turboReason is the decision reason recorded on a classic ask Turbo accepted.
const turboReason = "Turbo approved execution"

// SettingAutoApproveConversationAsks is the System Settings key for the global
// operator switch "Auto-approve conversation tool asks" (default off). A task-less
// classic ask — one raised by a conversation turn (chat or a finding retest), or by
// a background task call that carries no task id — has no per-task Turbo flag to read,
// so even with Turbo on every task it sits pending for a manual decision. When this
// switch is on, Turbo accepts such asks automatically and records them as decided by
// Turbo, exactly as per-task Turbo does for task asks. It never touches human-only
// asks, target-address requests, or company-grant scope. Read live, so it takes
// effect on the next poll with no restart.
const SettingAutoApproveConversationAsks = "auto_approve_conversation_asks"

// TurboCovers reports whether Turbo would decide the open request id right
// now: a task request whose task is in Turbo mode, or a task-less ask (classic
// or target-address) while the Auto-approve conversation tool asks switch is on;
// in either case not marked human-only. It takes no lock and decides nothing;
// ResolveInterceptTurbo and ResolveTargetRequestTurbo check again under the lock
// of the task row. A caller reads it before doing work an automatic decision
// needs, such as the lookup of a name.
func (d *DB) TurboCovers(id int64) (bool, error) {
	var taskID sql.NullString
	var humanOnly bool
	var taskTurbo sql.NullBool
	err := d.QueryRow(`SELECT ip.task_id,
	COALESCE(ip.audit->>'human_only','') = 'true',
	(SELECT t.turbo FROM tasks t WHERE t.id::text = ip.task_id AND t.deleted_at IS NULL)
FROM intercept_pending ip WHERE ip.id=$1 AND ip.status='pending'`, id).
		Scan(&taskID, &humanOnly, &taskTurbo)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if humanOnly {
		return false, nil
	}
	if taskID.Valid && taskID.String != "" {
		return taskTurbo.Valid && taskTurbo.Bool, nil
	}
	// Task-less ask (a conversation turn — chat or finding retest — or a background
	// task call with no task id): no per-task Turbo flag, so the conversation switch
	// decides it. Covers both classic asks and target-address requests; block rules
	// on a resolved target address are still enforced when the request is settled.
	return d.GetBool(SettingAutoApproveConversationAsks, false), nil
}

// PendingConversationAskIDs lists the open task-less classic asks (no task id, not
// a target-address request, not human-only) that the Auto-approve conversation tool
// asks sweep accepts when an operator turns the switch on.
func (d *DB) PendingConversationAskIDs() ([]int64, error) {
	rows, err := d.Query(`SELECT id FROM intercept_pending
WHERE status='pending' AND task_id IS NULL AND target_key IS NULL
  AND COALESCE(audit->>'human_only','') <> 'true' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ResolveInterceptTurbo accepts the open classic ask id on behalf of Turbo and
// records it as decided by turbo, with no approver. The task of the row is
// locked first, as a switch of the mode locks it, so an acceptance never
// commits after the switch off did. ok is false when the row is not open; a row
// Turbo may not decide returns ErrTurboNotApplied and stays as it was.
func (d *DB) ResolveInterceptTurbo(id int64) (ok bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var taskID sql.NullString
	err = tx.QueryRow(`SELECT task_id FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NULL`, id).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !taskID.Valid {
		// Task-less classic ask (conversation turn or a background task call with
		// no task id): there is no task row to read Turbo from, so the global
		// "Auto-approve conversation tool asks" switch decides it. No task row to
		// lock; the switch is read at decision time and the pending row is locked.
		if !d.GetBool(SettingAutoApproveConversationAsks, false) {
			return false, ErrTurboNotApplied
		}
		var humanOnly bool
		err = tx.QueryRow(`SELECT COALESCE(audit->>'human_only','') = 'true' FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NULL FOR UPDATE`, id).Scan(&humanOnly)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if humanOnly {
			return false, ErrTurboNotApplied
		}
		if ok, err = resolveIntercept(tx, id, "allowed", "allow", turboReason, DecidedByTurbo, "", ""); err != nil || !ok {
			return false, err
		}
		return true, tx.Commit()
	}
	taskIDValue, err := strconv.ParseInt(taskID.String, 10, 64)
	if err != nil {
		return false, fmt.Errorf("approval request %d: task id %q: %w", id, taskID.String, err)
	}
	// Lock task before pending, matching task deletion's lock order.
	var turbo bool
	err = tx.QueryRow(`SELECT turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskIDValue).Scan(&turbo)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !turbo) {
		return false, ErrTurboNotApplied
	}
	if err != nil {
		return false, err
	}
	var humanOnly bool
	err = tx.QueryRow(`SELECT COALESCE(audit->>'human_only','') = 'true' FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NULL FOR UPDATE`, id).Scan(&humanOnly)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if humanOnly {
		return false, ErrTurboNotApplied
	}
	if ok, err = resolveIntercept(tx, id, "allowed", "allow", turboReason, DecidedByTurbo, "", ""); err != nil || !ok {
		return false, err
	}
	return true, tx.Commit()
}

// ResolveTargetRequestTurbo accepts the open target request id on behalf of
// Turbo, in the transaction a human approval uses: the displayed addresses (or
// resolved, for a request raised by name) are pinned for the task, and the row
// and the pin record turbo as the one who decided. A request Turbo may not
// decide returns ErrTurboNotApplied and stays open; a task whose target gate is
// off gets the system denial a human approval gets (ErrTargetGateDisabled).
func (d *DB) ResolveTargetRequestTurbo(id int64, resolved *TargetAddresses) (pin *TargetPin, ok bool, err error) {
	return d.resolveTargetRequest(id, true, decisionActor{class: DecidedByTurbo}, resolved)
}
