package db

// enablingLinkKind reports whether a finding's category set marks it as a
// plausible enabler in an attack chain and, if so, which link kind best
// describes an edge out of it. Broad mode (the operator's choice for the
// backfill): RCE, pivot, and working-credentials findings all count as enablers —
// a pivot as "pivots_to" (the strongest "it got me further" signal), the others
// as "enables". A finding in none of those categories is not an enabler
// (ok=false), so nothing downstream links back to it.
func enablingLinkKind(vulnclass, name string) (kind string, ok bool) {
	for _, k := range FindingCategoriesFor(vulnclass, name) {
		switch k {
		case "pivot":
			return FindingLinkPivotsTo, true
		case "rce", "working_credentials":
			kind, ok = FindingLinkEnables, true
		}
	}
	return kind, ok
}

// inferredLinkConfidence is stamped on links the inference pass derives from the
// exploration DAG. It is deliberately modest — well below an agent- or
// operator-asserted link — to mark these as heuristic, not asserted.
const inferredLinkConfidence = 0.4

// inferFinding is the slice of a finding the inference pass needs: its id, the
// exploration node it was reported at, that node's exploration, and — when the
// finding itself is an enabler — the link kind to use for edges out of it.
type inferFinding struct {
	id            int64
	nodeID        int64
	explorationID int64
	enablerKind   string // "" when this finding is not an enabler
}

// InferAttackPathLinks derives source='inferred' finding_links from the existing
// exploration DAG, so causal chains already present in the data light up on the
// Attack path tab without waiting for a new agent run. For every finding it walks
// the finding's lineage (its ancestors in the exploration graph) and, for each
// ANCESTOR finding that is an enabler — RCE, pivot, or working credentials, in
// "broad" mode: every enabling ancestor, not just the nearest — records an
// inferred link ancestor→finding (a pivot ancestor as 'pivots_to', the rest as
// 'enables').
//
// It is idempotent: AddFindingLink no-ops on an existing (from, target, kind)
// triple and keeps the first assertion's source, so a re-run adds nothing new and
// never downgrades an agent- or operator-asserted link to 'inferred'. It only
// inserts, never deletes. created counts links newly added by this run; scanned is
// the number of node-anchored findings examined.
func (d *DB) InferAttackPathLinks() (created, scanned int, err error) {
	// Every finding anchored to an exploration node, with that node's exploration
	// and the finding's class/name (for category classification).
	rows, err := d.Query(`
SELECT f.id, f.node_id, n.exploration_id, COALESCE(f.vulnclass, ''), COALESCE(f.name, '')
FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id
WHERE f.node_id IS NOT NULL`)
	if err != nil {
		return 0, 0, err
	}
	var findings []inferFinding
	byNode := make(map[int64]inferFinding)
	for rows.Next() {
		var f inferFinding
		var vulnclass, name string
		if err := rows.Scan(&f.id, &f.nodeID, &f.explorationID, &vulnclass, &name); err != nil {
			rows.Close()
			return 0, 0, err
		}
		f.enablerKind, _ = enablingLinkKind(vulnclass, name)
		findings = append(findings, f)
		byNode[f.nodeID] = f
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()

	// Net new links = rows added across the whole pass (the pass only ever inserts,
	// and AddFindingLink no-ops on conflict), which also keeps the count honest
	// under re-runs without threading an "inserted?" flag through AddFindingLink.
	before, err := d.countFindingLinks()
	if err != nil {
		return 0, 0, err
	}

	conf := inferredLinkConfidence
	for _, f := range findings {
		scanned++
		ancestors, err := d.ancestorNodeIDs(f.explorationID, f.nodeID)
		if err != nil {
			return 0, scanned, err
		}
		for _, anc := range ancestors {
			a, ok := byNode[anc]
			if !ok || a.enablerKind == "" || a.id == f.id {
				continue // ancestor node carries no enabler finding, or is this finding itself
			}
			if _, err := d.AddFindingLink(a.id, &f.id, nil, a.enablerKind, FindingLinkSourceInferred, &conf); err != nil {
				return 0, scanned, err
			}
		}
	}

	after, err := d.countFindingLinks()
	if err != nil {
		return 0, scanned, err
	}
	return after - before, scanned, nil
}

// ancestorNodeIDs returns the ids of every node that can reach nodeID within the
// given exploration (its ancestors, following edges forward src→dst), excluding
// nodeID itself. It reuses the same ancestor walk as FindingLineage.
func (d *DB) ancestorNodeIDs(explorationID, nodeID int64) ([]int64, error) {
	rows, err := d.Query(lineageAncestorsCTE+`
SELECT id FROM anc WHERE id <> $2`, explorationID, nodeID)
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

// countFindingLinks returns the total number of attack-path links.
func (d *DB) countFindingLinks() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM finding_links`).Scan(&n)
	return n, err
}
