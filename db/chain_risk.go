package db

import "strings"

// Attack-path chaining (slice 4): chain-risk severity uplift.
//
// A finding's own severity scores it in isolation. But a finding that ENABLES a
// worse one is more urgent than its own severity suggests: a medium set of working
// credentials that unlocks a critical RCE is, for prioritization, a critical-class
// problem — fix it and the chain breaks upstream. This is the signal the operator
// asked for: surface the non-critical findings that are dangerous because of what
// they chain into.
//
// ChainRisk turns the finding_links graph (built by the agent, the DAG pass, the
// lateral pass, and later the LLM pass) into two per-finding numbers:
//   - EffectiveSeverity: the most severe of the finding itself and every finding
//     reachable from it by following enables/pivots/escalates edges outward. A low
//     finding that reaches a critical reads as critical.
//   - DownstreamCount: how many distinct findings it enables, directly or
//     transitively — its blast radius, and the "fix once, break many" number.
type ChainRisk struct {
	EffectiveSeverity string
	DownstreamCount   int
}

// chainSeverityRank orders severities most-severe-first (0 = critical). Unknown or
// empty severities sort last, mirroring the CASE the worklist query uses.
func chainSeverityRank(s string) int {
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

// canonicalSeverity maps a rank back to its lowercase severity label, so the
// effective severity a finding carries matches the severity vocabulary the UI
// badges use. Rank 4 (unknown) falls back to the finding's own severity string
// unchanged — an uplift is only ever to a named, more-severe level.
func canonicalSeverity(rank int, fallback string) string {
	switch rank {
	case 0:
		return "critical"
	case 1:
		return "high"
	case 2:
		return "medium"
	case 3:
		return "low"
	default:
		return fallback
	}
}

// ChainRiskFor computes the chain risk of each target finding from the global
// finding→finding link graph. It loads the whole graph once and walks each target's
// outbound reachable set (cycle-safe), so a target's EffectiveSeverity reflects the
// worst finding it can lead to and DownstreamCount its transitive fan-out. Targets
// with no outbound edges get {own severity, 0}. An empty targets list reads nothing.
func (d *DB) ChainRiskFor(targets []int64) (map[int64]ChainRisk, error) {
	out := make(map[int64]ChainRisk, len(targets))
	if len(targets) == 0 {
		return out, nil
	}

	// Outbound adjacency over finding→finding edges (asset-target links carry no
	// severity and cannot extend a finding chain, so they are ignored here).
	adj := make(map[int64][]int64)
	// Edges the adjudicator refuted are excluded, so a disproven dependency no longer
	// inflates an upstream finding's effective severity or blast radius (Phase C).
	rows, err := d.Query(`SELECT from_finding_id, to_finding_id FROM finding_links l WHERE l.to_finding_id IS NOT NULL AND ` + notRefutedPredicate)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var from, to int64
		if err := rows.Scan(&from, &to); err != nil {
			rows.Close()
			return nil, err
		}
		adj[from] = append(adj[from], to)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// Severity of every finding, for ranking the reachable set, plus which findings are
	// still a live attack step. Fixed/resolved/false-positive/duplicate findings are
	// skipped during the walk below, so a remediated downstream finding no longer
	// inflates an upstream finding's effective severity or blast radius.
	sev := make(map[int64]string)
	live := make(map[int64]bool)
	srows, err := d.Query(`SELECT id, COALESCE(severity, ''), COALESCE(status, '') FROM findings`)
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var id int64
		var s, status string
		if err := srows.Scan(&id, &s, &status); err != nil {
			srows.Close()
			return nil, err
		}
		sev[id] = s
		live[id] = !findingExcludedFromChains(status)
	}
	if err := srows.Err(); err != nil {
		srows.Close()
		return nil, err
	}
	srows.Close()

	for _, t := range targets {
		// A target that is itself no longer a live attack step (fixed/resolved/false
		// positive/duplicate) carries no chain risk: it reports its own severity with an
		// empty downstream set, and the graph is not walked from it. Without this guard a
		// fixed target still accumulated a downstream set below, so a remediated finding
		// could read as uplifted — the mirror of the fixed-DOWNSTREAM exclusion.
		if !live[t] {
			out[t] = ChainRisk{
				EffectiveSeverity: canonicalSeverity(chainSeverityRank(sev[t]), sev[t]),
				DownstreamCount:   0,
			}
			continue
		}

		// BFS over outbound edges; visited is the downstream set (never includes t,
		// so a cycle back to t cannot inflate the count or the reach).
		visited := make(map[int64]bool)
		queue := make([]int64, 0, len(adj[t]))
		queue = append(queue, adj[t]...)
		for i := 0; i < len(queue); i++ {
			n := queue[i]
			if n == t || visited[n] || !live[n] {
				continue
			}
			visited[n] = true
			queue = append(queue, adj[n]...)
		}

		bestRank := chainSeverityRank(sev[t])
		for n := range visited {
			if rk := chainSeverityRank(sev[n]); rk < bestRank {
				bestRank = rk
			}
		}
		out[t] = ChainRisk{
			EffectiveSeverity: canonicalSeverity(bestRank, sev[t]),
			DownstreamCount:   len(visited),
		}
	}
	return out, nil
}
