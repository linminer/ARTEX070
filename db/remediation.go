package db

import (
	"database/sql"
	"sort"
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
	// ChainSeverity is the finding's severity after chain-risk uplift: the most
	// severe of itself and everything it enables downstream (see ChainRiskFor). It
	// equals Severity when the finding leads nowhere worse, and is the field the
	// worklist prioritizes on — a low finding that unlocks a critical surfaces high.
	ChainSeverity string `json:"chain_severity"`
	// ChainCount is how many distinct findings this one enables downstream — its
	// blast radius, and the "fix once, break many" number.
	ChainCount int `json:"chain_count"`
}

// RemediationWorklist returns every finding that carries remediation guidance, ordered by
// CHAIN-RISK severity (critical first) then most recent, so a remediation team works the
// highest-impact fixes first — including a non-critical finding that is dangerous only
// because of what it chains into. remediation is the generated column derived from report
// (migration 0036), so this reads the fix guidance without ever loading the full report
// blobs; the chain-risk uplift comes from ChainRiskFor over the finding_links graph.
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
		it.ChainSeverity = it.Severity // default; overwritten by the chain-risk pass below
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Chain-risk uplift: raise each item's effective severity to the worst finding it
	// enables downstream, then re-order so those uplifted items sort with their peers.
	ids := make([]int64, len(out))
	for i, it := range out {
		ids[i] = it.ID
	}
	risk, err := d.ChainRiskFor(ids)
	if err != nil {
		return nil, err
	}
	for _, it := range out {
		if r, ok := risk[it.ID]; ok {
			if r.EffectiveSeverity != "" {
				it.ChainSeverity = r.EffectiveSeverity
			}
			it.ChainCount = r.DownstreamCount
		}
	}
	// Stable re-sort by effective (chain) severity, then own severity, then recency —
	// the SQL already delivered the own-severity/recency order, so equal chain-risk
	// items keep it.
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := chainSeverityRank(out[i].ChainSeverity), chainSeverityRank(out[j].ChainSeverity); ri != rj {
			return ri < rj
		}
		return chainSeverityRank(out[i].Severity) < chainSeverityRank(out[j].Severity)
	})
	return out, nil
}
