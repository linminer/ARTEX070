package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Credential typing for a finding_links edge (migration 0044_finding_link_credential).
//
// When the chain reasoner finds an edge whose mechanism is credential/token reuse —
// the target authenticates with a credential the source finding leaks, mints, or
// forges — it types that edge here with the credential CLASS. A retest consumes this
// to tell credential-dependent findings apart (Rung 0: a stale captured token cannot
// alone seal `reproduced`) and to decide same-class cascade suggestions (Rung 1). It
// is a PRIOR, not a verdict: the typing is a model hypothesis (link source
// 'inferred_llm'), and a retest still verifies current state.

// maxCredentialClass bounds a stored credential-class label; the reasoner emits it as
// free text, so cap it rather than trust its length.
const maxCredentialClass = 160

// credentialClassUnknown is the placeholder when an edge is marked a credential
// dependency but no class could be named. It is still useful: it tells a retest the
// edge IS credential-dependent, even when the class is too coarse to drive same-class
// cascade suggestions.
const credentialClassUnknown = "unknown"

// LinkCredentialDependency is the credential typing attached to one finding_links
// edge: the edge's mechanism is that the target reuses a credential of CredentialClass
// that the source produces. Keyed to the link (one typing per edge).
type LinkCredentialDependency struct {
	LinkID          int64
	CredentialClass string
	Rationale       string
	CreatedAt       time.Time
}

// normalizeCredentialClass trims and bounds a reasoner-supplied class label,
// defaulting to credentialClassUnknown when empty. It does NOT lowercase: a class may
// carry a case-significant key id (e.g. "jwt:rs256:kid=AbC").
func normalizeCredentialClass(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return credentialClassUnknown
	}
	if len(s) > maxCredentialClass {
		s = strings.TrimSpace(s[:maxCredentialClass])
	}
	return s
}

// UpsertLinkCredential types an existing finding_links edge as a credential
// dependency. It is idempotent and ADD-ONLY: the first typing of an edge wins — a
// re-run of the reasoner, or a later run that refines the class, never overwrites an
// edge already typed — mirroring how finding_links itself keeps its first assertion.
// It attaches to any existing edge, including one a deterministic pass created without
// typing. class is normalized (empty → "unknown"); rationale is stored trimmed.
func (d *DB) UpsertLinkCredential(linkID int64, class, rationale string) error {
	if linkID <= 0 {
		return fmt.Errorf("link id must be positive")
	}
	_, err := d.Exec(`
INSERT INTO finding_link_credential (link_id, credential_class, rationale)
VALUES ($1, $2, $3)
ON CONFLICT (link_id) DO NOTHING`, linkID, normalizeCredentialClass(class), strings.TrimSpace(rationale))
	return err
}

// CredentialDependencyForLink returns the credential typing of one edge, or
// (nil, nil) when the edge is not typed as a credential dependency.
func (d *DB) CredentialDependencyForLink(linkID int64) (*LinkCredentialDependency, error) {
	var c LinkCredentialDependency
	err := d.QueryRow(`
SELECT link_id, credential_class, rationale, created_at
FROM finding_link_credential WHERE link_id=$1`, linkID).
		Scan(&c.LinkID, &c.CredentialClass, &c.Rationale, &c.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// IncomingCredentialDependency is a credential dependency pointing AT a finding: the
// edge SourceFindingID --(credential: CredentialClass)--> the queried finding. This is
// what a retest consumes to decide "this finding depends on a credential an upstream
// finding produces" (Rung 0: do not trust the stale token; Rung 1: retest the source
// first). LinkKind/LinkSource/Confidence carry the edge's provenance so the consumer
// can weight it (an inferred_llm hypothesis vs. an operator-asserted edge).
type IncomingCredentialDependency struct {
	LinkID          int64
	SourceFindingID int64
	CredentialClass string
	Rationale       string
	LinkKind        string
	LinkSource      string
	Confidence      *float64
}

// CredentialDependenciesTargeting returns every credential dependency whose edge
// points at findingID (findingID is the edge's to_finding_id), newest edge first.
// Empty when the finding depends on no typed credential source.
func (d *DB) CredentialDependenciesTargeting(findingID int64) ([]IncomingCredentialDependency, error) {
	if findingID <= 0 {
		return nil, nil
	}
	// A refuted edge (the adjudicator found the target did not consume this credential)
	// no longer drives the Rung-0 retest guard (Phase C). No-op until adjudication runs.
	rows, err := d.Query(`
SELECT c.link_id, l.from_finding_id, c.credential_class, c.rationale, l.kind, l.source, l.confidence
FROM finding_link_credential c
JOIN finding_links l ON l.id = c.link_id
WHERE l.to_finding_id = $1
  AND `+notRefutedPredicate+`
ORDER BY c.link_id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncomingCredentialDependency{}
	for rows.Next() {
		var dep IncomingCredentialDependency
		if err := rows.Scan(&dep.LinkID, &dep.SourceFindingID, &dep.CredentialClass, &dep.Rationale, &dep.LinkKind, &dep.LinkSource, &dep.Confidence); err != nil {
			return nil, err
		}
		out = append(out, dep)
	}
	return out, rows.Err()
}

// HeuristicCredentialDependency is a COARSE, fallback credential-dependency hint: an
// incoming attack-path edge whose SOURCE finding is in the working_credentials
// category. Unlike IncomingCredentialDependency it carries no credential class — it
// comes from the deterministic inference pass (InferAttackPathLinks: link source
// 'inferred', confidence ~0.4, exploration-DAG ancestry, NOT verified data-flow), so a
// retest treats it only as a prompt to re-verify, never as a fact. It exists because
// the LLM chain reasoner that produces typed edges may never have run on an instance;
// the Rung 0 retest guard must still fire on the deterministic enabler edges present.
type HeuristicCredentialDependency struct {
	LinkID          int64
	SourceFindingID int64
	SourceName      string // source finding's name (or vulnclass when unnamed), for the retester to read
	LinkKind        string
	LinkSource      string
	Confidence      *float64
}

// CredentialDependencyHeuristicsTargeting returns incoming edges pointing at findingID
// whose SOURCE finding is a working_credentials finding — the fallback used when no
// typed credential edge exists. It excludes edges already typed (reported with their
// class by CredentialDependenciesTargeting instead), so the two views never double-count
// one edge. Category classification is token-based (FindingCategoriesFor), so it is
// applied in Go after the query. Empty when no incoming edge comes from a
// working_credentials source.
func (d *DB) CredentialDependencyHeuristicsTargeting(findingID int64) ([]HeuristicCredentialDependency, error) {
	if findingID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT l.id, l.from_finding_id, COALESCE(f.name,''), COALESCE(f.vulnclass,''), l.kind, l.source, l.confidence
FROM finding_links l
JOIN findings f ON f.id = l.from_finding_id
WHERE l.to_finding_id = $1
  AND l.from_finding_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM finding_link_credential c WHERE c.link_id = l.id)
  AND `+notRefutedPredicate+`
ORDER BY l.id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HeuristicCredentialDependency{}
	for rows.Next() {
		var (
			dep             HeuristicCredentialDependency
			name, vulnclass string
		)
		if err := rows.Scan(&dep.LinkID, &dep.SourceFindingID, &name, &vulnclass, &dep.LinkKind, &dep.LinkSource, &dep.Confidence); err != nil {
			return nil, err
		}
		isCred := false
		for _, k := range FindingCategoriesFor(vulnclass, name) {
			if k == "working_credentials" {
				isCred = true
				break
			}
		}
		if !isCred {
			continue
		}
		dep.SourceName = name
		if dep.SourceName == "" {
			dep.SourceName = vulnclass
		}
		out = append(out, dep)
	}
	return out, rows.Err()
}
