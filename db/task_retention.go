package db

// Auto-archive retention: selects terminal tasks that have aged past the
// operator-configured retention window so the background sweeper can move them to
// cold storage through the ordinary archive path. Selection is deliberately
// conservative; the authoritative eligibility rules (dependent tasks, state) stay
// in QueueTaskArchive, which the sweeper calls per id.

// TasksEligibleForAutoArchive returns up to limit task ids the auto-archive
// sweeper should queue: terminal (done/failed/timeout), completed more than
// olderThanDays ago, not pinned, not soft-deleted, and not already archived or
// queued. olderThanDays < 1 disables the sweep (returns nil). Dependent tasks are
// intentionally NOT filtered here — QueueTaskArchive is the single source of truth
// for the inheritance rule and rejects them — so this query stays a cheap
// pre-filter. Oldest-completed first, so the longest-idle tasks archive first.
func (d *DB) TasksEligibleForAutoArchive(olderThanDays, limit int) ([]int64, error) {
	if olderThanDays < 1 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT t.id
  FROM tasks t
 WHERE t.deleted_at IS NULL
   AND t.status IN ('done','failed','timeout')
   AND t.completed_at IS NOT NULL
   AND t.completed_at < now() - make_interval(days => $1)
   AND t.pinned_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM task_archives a WHERE a.task_id = t.id)
 ORDER BY t.completed_at
 LIMIT $2`, olderThanDays, limit)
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
