package db

import (
	"fmt"
	"sort"
	"strings"
)

// Attack-path chaining (slice 7): attack paths as first-class, distinct issues.
//
// The earlier slices build the attack-path graph (agent-asserted, DAG-inferred,
// lateral, and LLM-proposed edges) and fold a chain's downstream risk back into each
// finding's priority (the remediation uplift). What they never produce is the thing an
// attacker actually reasons about: a whole end-to-end path. This file enumerates those
// paths — each a chain of findings from an entry (a finding nothing else enables) to an
// objective (where the chain dead-ends) — and annotates every path with:
//
//   - its worst severity (a path is as dangerous as its most severe step), and
//   - its weakest link: the LEAST severe finding on the path, i.e. the cheapest single
//     fix that severs the whole chain. This is the payoff the original feature asked
//     for — a medium that holds up a critical path is the cheapest lever an operator
//     has, and here it is named explicitly.
//
// It also reports keystones: findings that lie on the most paths, so "fix one, break
// many" is a ranked list rather than a hunt. Paths are computed on read from the live
// graph (no stored table, no migration), so they always reflect the current edges —
// LLM-proposed ones included.

const (
	// maxAttackPaths bounds enumeration on dense graphs; past it the report is marked
	// Truncated. Paths are simple (no repeated finding), so this is a safety valve, not
	// an expected limit for a normal engagement.
	maxAttackPaths = 500
	// maxAttackPathHops bounds a single path's length, so one very long lineage cannot
	// dominate the walk.
	maxAttackPathHops = 12
	// maxKeystones caps the "fix one, break many" list.
	maxKeystones = 10
)

// AttackPathNode is one finding as it appears on a path: enough to render and rank it.
type AttackPathNode struct {
	ID       int64  `json:"id"`
	RefCode  string `json:"ref_code"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

// AttackPath is one end-to-end chain of findings, ordered entry → objective. Severity
// is the worst on the path; WeakestLink is the least-severe finding on it (the cheapest
// cut that breaks the chain) with its own severity. Kinds holds the edge kind of each
// hop (len == len(Nodes)-1).
type AttackPath struct {
	Nodes           []AttackPathNode `json:"nodes"`
	Kinds           []string         `json:"kinds"`
	Length          int              `json:"length"`
	Severity        string           `json:"severity"`
	Entry           string           `json:"entry"`
	Objective       string           `json:"objective"`
	WeakestLink     string           `json:"weakest_link"`
	WeakestSeverity string           `json:"weakest_severity"`
}

// AttackPathKeystone is a finding that lies on PathCount enumerated paths: a chokepoint
// where one fix severs many chains.
type AttackPathKeystone struct {
	ID        int64  `json:"id"`
	RefCode   string `json:"ref_code"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	PathCount int    `json:"path_count"`
}

// AttackPathReport is the enumeration result: the paths (worst-severity first),
// the keystones (most-shared first), and whether enumeration hit its cap.
type AttackPathReport struct {
	Paths     []AttackPath         `json:"paths"`
	Keystones []AttackPathKeystone `json:"keystones"`
	Truncated bool                 `json:"truncated"`
}

// attackPathSeverityRank orders severities with 0 = most severe (matching the
// remediation/chain-risk convention). Unknown severities sort last. Named distinctly
// from chain_risk.go's chainSeverityRank so the two can coexist in the package.
func attackPathSeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	}
	return 4
}

// attackPathRef renders a node's stable reference: its ref_code, or a synthesized
// ARTEX-F-NNNNNN when a finding somehow has none.
func attackPathRef(n AttackPathNode) string {
	if n.RefCode != "" {
		return n.RefCode
	}
	return fmt.Sprintf("ARTEX-F-%06d", n.ID)
}

// buildAttackPath annotates an ordered id sequence with its nodes, worst severity,
// weakest link (least-severe node; ties resolve to the earliest), and endpoints.
func buildAttackPath(path []int64, kinds []string, nodes map[int64]AttackPathNode) AttackPath {
	ap := AttackPath{Length: len(path) - 1, Kinds: kinds}
	worstRank, weakestRank := 1<<30, -1
	for _, id := range path {
		n := nodes[id]
		ap.Nodes = append(ap.Nodes, n)
		r := attackPathSeverityRank(n.Severity)
		if r < worstRank {
			worstRank = r
			ap.Severity = n.Severity
		}
		if r > weakestRank {
			weakestRank = r
			ap.WeakestLink = attackPathRef(n)
			ap.WeakestSeverity = n.Severity
		}
	}
	ap.Entry = attackPathRef(ap.Nodes[0])
	ap.Objective = attackPathRef(ap.Nodes[len(ap.Nodes)-1])
	return ap
}

// enumerateAttackPaths walks the finding→finding edges and returns every maximal simple
// attack path from an entry (a finding with no inbound edge) to a dead end, plus the
// keystone findings. Asset-target edges are ignored (a path here is a chain of
// findings). Parallel edges collapse (first kind kept); self-loops are dropped;
// endpoints without node metadata are skipped. Cycle-safe (a node already on the
// current path is never revisited) and capped at maxAttackPaths / maxAttackPathHops.
func enumerateAttackPaths(links []FindingLink, nodes map[int64]AttackPathNode) AttackPathReport {
	type edge struct {
		to   int64
		kind string
	}
	adj := make(map[int64][]edge)
	indeg := make(map[int64]int)
	isFrom := make(map[int64]bool)
	seen := make(map[[2]int64]bool)
	has := func(id int64) bool { _, ok := nodes[id]; return ok }

	for _, l := range links {
		if l.ToFindingID == nil {
			continue
		}
		from, to := l.FromFindingID, *l.ToFindingID
		if from == to || !has(from) || !has(to) {
			continue
		}
		key := [2]int64{from, to}
		if seen[key] {
			continue
		}
		seen[key] = true
		adj[from] = append(adj[from], edge{to: to, kind: l.Kind})
		indeg[to]++
		isFrom[from] = true
	}

	// Entries: findings that start a chain — they have outbound edges and nothing
	// enables them.
	var entries []int64
	for id := range isFrom {
		if indeg[id] == 0 {
			entries = append(entries, id)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i] < entries[j] })

	paths := []AttackPath{}
	pathCount := make(map[int64]int)
	truncated := false

	var walk func(path []int64, kinds []string, onPath map[int64]bool)
	walk = func(path []int64, kinds []string, onPath map[int64]bool) {
		if len(paths) >= maxAttackPaths {
			truncated = true
			return
		}
		cur := path[len(path)-1]
		var nexts []edge
		if len(path)-1 < maxAttackPathHops {
			for _, e := range adj[cur] {
				if !onPath[e.to] {
					nexts = append(nexts, e)
				}
			}
		}
		if len(nexts) == 0 { // dead end, sink, or hop cap: emit the path so far
			if len(path) >= 2 {
				if len(paths) >= maxAttackPaths {
					truncated = true
					return
				}
				paths = append(paths, buildAttackPath(path, kinds, nodes))
				for _, id := range path {
					pathCount[id]++
				}
			}
			return
		}
		sort.Slice(nexts, func(i, j int) bool { return nexts[i].to < nexts[j].to })
		for _, e := range nexts {
			np := append(append([]int64(nil), path...), e.to)
			nk := append(append([]string(nil), kinds...), e.kind)
			onPath[e.to] = true
			walk(np, nk, onPath)
			delete(onPath, e.to)
			if truncated {
				return
			}
		}
	}

	for _, en := range entries {
		walk([]int64{en}, nil, map[int64]bool{en: true})
		if truncated {
			break
		}
	}

	sort.SliceStable(paths, func(i, j int) bool {
		if ri, rj := attackPathSeverityRank(paths[i].Severity), attackPathSeverityRank(paths[j].Severity); ri != rj {
			return ri < rj
		}
		if paths[i].Length != paths[j].Length {
			return paths[i].Length > paths[j].Length
		}
		return paths[i].Entry < paths[j].Entry
	})

	// Keystones: findings on two or more paths (a single-path node is already named as
	// that path's weakest link, so the keystone list is the cross-path leverage).
	keystones := []AttackPathKeystone{}
	for id, cnt := range pathCount {
		if cnt < 2 {
			continue
		}
		n := nodes[id]
		keystones = append(keystones, AttackPathKeystone{
			ID: id, RefCode: attackPathRef(n), Name: n.Name, Severity: n.Severity, PathCount: cnt,
		})
	}
	sort.Slice(keystones, func(i, j int) bool {
		if keystones[i].PathCount != keystones[j].PathCount {
			return keystones[i].PathCount > keystones[j].PathCount
		}
		if ri, rj := attackPathSeverityRank(keystones[i].Severity), attackPathSeverityRank(keystones[j].Severity); ri != rj {
			return ri < rj
		}
		return keystones[i].ID < keystones[j].ID
	})
	if len(keystones) > maxKeystones {
		keystones = keystones[:maxKeystones]
	}

	return AttackPathReport{Paths: paths, Keystones: keystones, Truncated: truncated}
}

// AttackPaths enumerates the attack paths in the current finding-links graph. It loads
// the whole edge set and the metadata of every finding, then runs the pure enumerator.
// Computed on read, so it always reflects the live graph (inferred and LLM-proposed
// edges included). It reads the EFFECTIVE graph: a refuted edge is excluded and a
// confirmed/revised edge carries its adjudicated kind, so the enumerated paths honor the
// adjudicator (Phase C). With no adjudications this is identical to the raw graph.
func (d *DB) AttackPaths() (AttackPathReport, error) {
	eff, err := d.EffectiveFindingLinks()
	if err != nil {
		return AttackPathReport{}, err
	}
	links := make([]FindingLink, len(eff))
	for i, e := range eff {
		links[i] = e.FindingLink // embedded edge carries the effective kind/confidence
	}
	nodes := make(map[int64]AttackPathNode)
	// Fixed, resolved, false-positive and duplicate findings are no longer live attack
	// steps, so they are left out of the node set; the enumerator then drops every edge
	// touching them (has()), severing any chain that ran through them.
	rows, err := d.Query(`SELECT id, COALESCE(ref_code, ''), COALESCE(name, ''), COALESCE(severity, ''), COALESCE(status, '') FROM findings`)
	if err != nil {
		return AttackPathReport{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var n AttackPathNode
		var status string
		if err := rows.Scan(&n.ID, &n.RefCode, &n.Name, &n.Severity, &status); err != nil {
			return AttackPathReport{}, err
		}
		if findingExcludedFromChains(status) {
			continue
		}
		nodes[n.ID] = n
	}
	if err := rows.Err(); err != nil {
		return AttackPathReport{}, err
	}
	return enumerateAttackPaths(links, nodes), nil
}
