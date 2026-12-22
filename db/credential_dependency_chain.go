package db

import (
	"database/sql"
	"errors"
	"time"
)

// Credential-dependency chain resolution (Phase C, the "up" direction).
//
// A credential-dependent finding's exploit authenticated with a credential that an
// upstream finding supplies. Retesting that SOURCE is a normal replay — "is the mint or
// leak still live?" — which sidesteps the forging gap the retester cannot cross itself.
// So a retest conditions on the source's CURRENT state: a source that is itself already
// fixed is strong evidence the minting vector is gone (a still-accepted stale token no
// longer means "still vulnerable"); a source still reproduced means the precondition is
// live and the leaf should be tested directly.
//
// This resolves the transitive upstream chain (A supplies B supplies the leaf) so the
// retester and the operator can see the whole chain and start at its beginning. It is a
// PRIOR built from heuristic edges (typed ~0.5 LLM, deterministic 0.4), never a verdict:
// it only aims the retest. No auto-cascade lives here.

// maxCredentialChainDepth bounds the transitive walk. The edges are heuristic and a
// chain this deep is already far past useful conditioning; the cap also backstops any
// cycle the visited-set misses.
const maxCredentialChainDepth = 6

// CredentialChainNode is one upstream finding in a credential-dependency chain, carrying
// the current state a retest conditions on. Depth 1 is a direct credential source of the
// queried finding, depth 2 is that source's own source, and so on.
type CredentialChainNode struct {
	FindingID          int64
	Name               string
	VulnClass          string
	Status             string // finding disposition (e.g. "fixed", "open")
	VerificationStatus string // machine axis (e.g. "verified", "unverified")
	LatestVerdict      string // most recent sealed retest verdict ("" if never retested)
	LatestVerdictAt    *time.Time
	CredentialClass    string // class of the edge from this node to its dependent; "" when heuristic/unknown
	Typed              bool   // true = typed (LLM) edge with a known class; false = deterministic working-credentials fallback
	Depth              int
	Confidence         *float64
}

// CredentialDependencyChain walks upstream from findingID over credential-dependency
// edges (typed first, then the deterministic working-credentials fallback), returning
// the sources in breadth-first order (direct sources first). It is depth-capped at
// maxCredentialChainDepth and cycle-safe (a finding already in the chain, or the queried
// finding itself, is never revisited), so a cyclic or pathological edge set terminates.
// Empty when the finding depends on no credential source.
func (d *DB) CredentialDependencyChain(findingID int64) ([]CredentialChainNode, error) {
	if findingID <= 0 {
		return nil, nil
	}
	visited := map[int64]bool{findingID: true}
	out := []CredentialChainNode{}
	type qItem struct {
		id    int64
		depth int
	}
	queue := []qItem{{findingID, 0}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxCredentialChainDepth {
			continue
		}
		sources, err := d.directCredentialSources(cur.id)
		if err != nil {
			return nil, err
		}
		for _, src := range sources {
			if visited[src.FindingID] {
				continue // cycle or already reached by a shorter path
			}
			visited[src.FindingID] = true
			src.Depth = cur.depth + 1
			if err := d.fillChainNodeState(&src); err != nil {
				return nil, err
			}
			out = append(out, src)
			queue = append(queue, qItem{src.FindingID, src.Depth})
		}
	}
	return out, nil
}

// directCredentialSources returns the immediate credential sources of one finding: the
// typed edges (class known) plus the deterministic working-credentials fallback (class
// unknown), deduplicated by source finding with the typed edge preferred. State fields
// are left for fillChainNodeState.
func (d *DB) directCredentialSources(findingID int64) ([]CredentialChainNode, error) {
	typed, err := d.CredentialDependenciesTargeting(findingID)
	if err != nil {
		return nil, err
	}
	heur, err := d.CredentialDependencyHeuristicsTargeting(findingID)
	if err != nil {
		return nil, err
	}
	seen := map[int64]bool{}
	out := make([]CredentialChainNode, 0, len(typed)+len(heur))
	for _, t := range typed {
		if seen[t.SourceFindingID] {
			continue
		}
		seen[t.SourceFindingID] = true
		out = append(out, CredentialChainNode{
			FindingID:       t.SourceFindingID,
			CredentialClass: t.CredentialClass,
			Typed:           true,
			Confidence:      t.Confidence,
		})
	}
	for _, h := range heur {
		if seen[h.SourceFindingID] {
			continue
		}
		seen[h.SourceFindingID] = true
		out = append(out, CredentialChainNode{
			FindingID:  h.SourceFindingID,
			Name:       h.SourceName,
			Typed:      false,
			Confidence: h.Confidence,
		})
	}
	return out, nil
}

// fillChainNodeState loads the current state a retest conditions on: the finding's name,
// class, disposition, machine verification status, and its most recent SEALED retest
// verdict (the newest finding_retests row that reached a verdict). A missing finding
// leaves the node's state fields empty rather than failing the whole walk.
func (d *DB) fillChainNodeState(n *CredentialChainNode) error {
	var verdictAt *time.Time
	err := d.QueryRow(`
SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
       COALESCE(f.vulnclass,''), COALESCE(f.status,''), COALESCE(f.verification_status,''),
       COALESCE((SELECT r.verdict FROM finding_retests r
                 WHERE r.finding_id=f.id AND r.verdict<>'' ORDER BY r.id DESC LIMIT 1), ''),
       (SELECT r.finished_at FROM finding_retests r
        WHERE r.finding_id=f.id AND r.verdict<>'' ORDER BY r.id DESC LIMIT 1)
FROM findings f WHERE f.id=$1`, n.FindingID).Scan(
		&n.Name, &n.VulnClass, &n.Status, &n.VerificationStatus, &n.LatestVerdict, &verdictAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	n.LatestVerdictAt = verdictAt
	return nil
}

// CredentialDependent is a finding that depends on the queried finding's credential: the
// edge queried-finding --(credential)--> DependentFindingID. It drives the "down"
// SUGGESTION (Phase C): when a credential source is fixed, its same-class dependents are
// the findings worth retesting next. It is only ever a suggestion — a dependent always
// gets its own real retest verdict; a source's fix never auto-flips a dependent.
type CredentialDependent struct {
	DependentFindingID int64
	Name               string
	VulnClass          string
	Status             string
	CredentialClass    string // class of the edge to the dependent; "" when heuristic/unknown
	Typed              bool
	Confidence         *float64
}

// CredentialDependentsOf returns the immediate findings that depend on findingID's
// credential: the typed outgoing credential edges (class known), plus — only when
// findingID is itself a working_credentials finding — its deterministic outgoing enabler
// edges (class unknown), excluding any already typed. Deduplicated by dependent, typed
// preferred. One level only, which is what a "retest the dependents next" suggestion
// needs; it never walks further or auto-verdicts anything.
func (d *DB) CredentialDependentsOf(findingID int64) ([]CredentialDependent, error) {
	if findingID <= 0 {
		return nil, nil
	}
	out := []CredentialDependent{}
	seen := map[int64]bool{}

	// A refuted edge is excluded, so a disproven dependency is not suggested as a
	// next-retest (Phase C). No-op until adjudication runs.
	typedRows, err := d.Query(`
SELECT l.to_finding_id, c.credential_class, l.confidence,
       COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
       COALESCE(f.vulnclass,''), COALESCE(f.status,'')
FROM finding_link_credential c
JOIN finding_links l ON l.id = c.link_id
JOIN findings f ON f.id = l.to_finding_id
WHERE l.from_finding_id = $1 AND l.to_finding_id IS NOT NULL
  AND `+notRefutedPredicate+`
ORDER BY l.id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	for typedRows.Next() {
		var dep CredentialDependent
		if err := typedRows.Scan(&dep.DependentFindingID, &dep.CredentialClass, &dep.Confidence,
			&dep.Name, &dep.VulnClass, &dep.Status); err != nil {
			typedRows.Close()
			return nil, err
		}
		dep.Typed = true
		if !seen[dep.DependentFindingID] {
			seen[dep.DependentFindingID] = true
			out = append(out, dep)
		}
	}
	typedRows.Close()
	if err := typedRows.Err(); err != nil {
		return nil, err
	}

	// Heuristic dependents apply only when this finding is itself a working_credentials
	// finding (it produces the credential others reuse).
	var srcName, srcVuln string
	if err := d.QueryRow(`SELECT COALESCE(name,''), COALESCE(vulnclass,'') FROM findings WHERE id=$1`, findingID).
		Scan(&srcName, &srcVuln); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return out, nil
		}
		return nil, err
	}
	isCred := false
	for _, k := range FindingCategoriesFor(srcVuln, srcName) {
		if k == "working_credentials" {
			isCred = true
			break
		}
	}
	if !isCred {
		return out, nil
	}
	heurRows, err := d.Query(`
SELECT l.to_finding_id, l.confidence,
       COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
       COALESCE(f.vulnclass,''), COALESCE(f.status,'')
FROM finding_links l
JOIN findings f ON f.id = l.to_finding_id
WHERE l.from_finding_id = $1 AND l.to_finding_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM finding_link_credential c WHERE c.link_id = l.id)
  AND `+notRefutedPredicate+`
ORDER BY l.id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer heurRows.Close()
	for heurRows.Next() {
		var dep CredentialDependent
		if err := heurRows.Scan(&dep.DependentFindingID, &dep.Confidence, &dep.Name,
			&dep.VulnClass, &dep.Status); err != nil {
			return nil, err
		}
		if seen[dep.DependentFindingID] {
			continue
		}
		seen[dep.DependentFindingID] = true
		out = append(out, dep)
	}
	return out, heurRows.Err()
}
