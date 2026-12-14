package db

import (
	"database/sql"
	"time"
)

// RemediationItem is one row of the remediation worklist: a finding that carries
// remediation guidance, with just the fields the worklist view and its export need.
// Categories are the finding-category taxonomy keys (see FindingCategoriesFor), so the
// worklist can group or filter without re-deriving them client-side.
type RemediationItem struct {
	ID          int64     `json:"id"`
	RefCode     string    `json:"ref_code"`
	Name        string    `json:"name"`
	VulnClass   string    `json:"vulnclass"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"`
	Categories  []string  `json:"categories"`
	Remediation string    `json:"remediation"`
	TaskID      *int64    `json:"task_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// RemediationWorklist returns every finding that carries remediation guidance, ordered by
// severity (critical first) then most recent, so a remediation team works the highest-impact
// fixes first. remediation is the generated column derived from report (migration 0036), so
// this reads the fix guidance without ever loading the full report blobs.
func (d *DB) RemediationWorklist() ([]*RemediationItem, error) {
	const q = `
		SELECT f.id, COALESCE(f.ref_code, ''), COALESCE(f.name, ''), COALESCE(f.vulnclass, ''),
		       COALESCE(f.severity, ''), COALESCE(f.status, 'pending'), f.remediation, f.task_id, f.created_at
		FROM findings f
		WHERE f.remediation IS NOT NULL
		ORDER BY CASE lower(COALESCE(f.severity, ''))
		           WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4
		         END,
		         f.created_at DESC, f.id DESC`
	rows, err := d.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*RemediationItem, 0)
	for rows.Next() {
		it := &RemediationItem{}
		var taskID sql.NullInt64
		if err := rows.Scan(&it.ID, &it.RefCode, &it.Name, &it.VulnClass, &it.Severity,
			&it.Status, &it.Remediation, &taskID, &it.CreatedAt); err != nil {
			return nil, err
		}
		if taskID.Valid {
			v := taskID.Int64
			it.TaskID = &v
		}
		it.Categories = FindingCategoriesFor(it.VulnClass, it.Name)
		if it.Categories == nil {
			it.Categories = []string{}
		}
		out = append(out, it)
	}
	return out, rows.Err()
}
