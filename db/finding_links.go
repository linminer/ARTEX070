package db

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// FindingLink is one curated causal edge of the attack-path graph: "the finding
// FromFindingID enabled ToFindingID" (or gave access to ToAssetID). It is
// distinct from the exploration DAG (exploration_edges), which records what the
// agent explored — this is the asserted kill-chain. Exactly one of ToFindingID /
// ToAssetID is set (the DB enforces it).
type FindingLink struct {
	ID            int64
	FromFindingID int64
	ToFindingID   *int64   // set for a finding→finding edge (nil otherwise)
	ToAssetID     *int64   // set for a finding→asset edge (nil otherwise)
	Kind          string   // enables | pivots_to | escalates
	Confidence    *float64 // nil = not given
	Source        string   // agent | inferred | operator
	CreatedAt     time.Time
}

// Finding-link kinds (finding_links.kind). Mirrors the CHECK in migration 0035.
const (
	FindingLinkEnables   = "enables"   // A enabled B (A is a precondition for B)
	FindingLinkPivotsTo  = "pivots_to" // A was used to pivot to B / asset C
	FindingLinkEscalates = "escalates" // A escalated into B (e.g. creds → RCE → admin)
)

// Finding-link sources (finding_links.source): who asserted the edge.
const (
	FindingLinkSourceAgent       = "agent"        // asserted by the worker via report_finding's enabled_by
	FindingLinkSourceInferred    = "inferred"     // derived by a deterministic pass (DAG lineage, lateral segment)
	FindingLinkSourceInferredLLM = "inferred_llm" // proposed by the LLM chain reasoner (a model hypothesis)
	FindingLinkSourceOperator    = "operator"     // set by a human operator
)

// ValidFindingLinkKind reports whether s is a known attack-path edge kind.
func ValidFindingLinkKind(s string) bool {
	switch s {
	case FindingLinkEnables, FindingLinkPivotsTo, FindingLinkEscalates:
		return true
	}
	return false
}

// ValidFindingLinkSource reports whether s is a known attack-path edge source.
func ValidFindingLinkSource(s string) bool {
	switch s {
	case FindingLinkSourceAgent, FindingLinkSourceInferred, FindingLinkSourceInferredLLM, FindingLinkSourceOperator:
		return true
	}
	return false
}

// parseFindingRef extracts a finding id from a human-supplied reference: either a
// bare numeric id ("123") or a ref_code ("ARTEX-F-000123", case-insensitive, any
// zero-padding). ok is false when s is neither. It is a pure string parse — it
// does not check that the finding exists; FindingIDByRef does that.
func parseFindingRef(s string) (id int64, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	// ref_code form: ARTEX-F-<digits>. The numeric suffix IS the id (ref_code is a
	// STORED generated column: 'ARTEX-F-' || lpad(id::text, 6, '0')).
	if rest, cut := strings.CutPrefix(strings.ToUpper(s), "ARTEX-F-"); cut {
		s = rest
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// ParseFindingRef is the exported, DB-free parse of a human-supplied finding
// reference (bare id or ARTEX-F-code). It lets callers extract many references from
// a pasted blob without a database round-trip per token; verify existence in bulk
// afterwards (e.g. ResolveFindingsForRetest) rather than one FindingIDByRef call
// each.
func ParseFindingRef(s string) (id int64, ok bool) { return parseFindingRef(s) }

// FindingIDByRef resolves a finding reference (numeric id or ref_code) to the
// findings-table id, verifying the finding actually exists. It returns (0, nil)
// when the reference is unparseable or names no finding, so a caller can treat a
// stale/unknown reference as "skip this link" rather than a hard error.
func (d *DB) FindingIDByRef(ref string) (int64, error) {
	id, ok := parseFindingRef(ref)
	if !ok {
		return 0, nil
	}
	var found int64
	err := d.QueryRow(`SELECT id FROM findings WHERE id=$1`, id).Scan(&found)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return found, err
}

// AddFindingLink inserts one curated attack-path edge and returns its id. Exactly
// one of toFindingID / toAssetID must be non-nil (a finding→finding or a
// finding→asset edge). It is idempotent on the (from, target, kind) triple: a
// second call with the same triple returns the existing row's id and changes
// nothing (the first assertion, and its source, wins). The kind and source must
// be valid; the FKs guarantee the endpoints exist.
func (d *DB) AddFindingLink(fromFindingID int64, toFindingID, toAssetID *int64, kind, source string, confidence *float64) (int64, error) {
	if fromFindingID <= 0 {
		return 0, fmt.Errorf("from_finding_id must be positive")
	}
	if (toFindingID == nil) == (toAssetID == nil) {
		return 0, fmt.Errorf("a finding link needs exactly one target (a finding or an asset)")
	}
	if toFindingID != nil && *toFindingID == fromFindingID {
		return 0, fmt.Errorf("a finding cannot link to itself")
	}
	if kind == "" {
		kind = FindingLinkEnables
	}
	if source == "" {
		source = FindingLinkSourceAgent
	}
	if !ValidFindingLinkKind(kind) {
		return 0, fmt.Errorf("invalid finding link kind %q", kind)
	}
	if !ValidFindingLinkSource(source) {
		return 0, fmt.Errorf("invalid finding link source %q", source)
	}
	var id int64
	// The no-op DO UPDATE lets RETURNING yield the existing row's id on conflict
	// (DO NOTHING returns no row), keeping the call idempotent while still
	// reporting the link id.
	err := d.QueryRow(`
INSERT INTO finding_links (from_finding_id, to_finding_id, to_asset_id, kind, source, confidence)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (from_finding_id, COALESCE(to_finding_id, 0), COALESCE(to_asset_id, 0), kind)
DO UPDATE SET source = finding_links.source
RETURNING id`, fromFindingID, toFindingID, toAssetID, kind, source, confidence).Scan(&id)
	return id, err
}

// FindingLinksTouching returns every attack-path edge with the given finding at
// either end (as the source, or as a finding target), oldest first. Used to build
// a finding's attack-path graph. Returns an empty slice when the finding has none.
func (d *DB) FindingLinksTouching(findingID int64) ([]FindingLink, error) {
	if findingID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT id, from_finding_id, to_finding_id, to_asset_id, kind, confidence, source, created_at
FROM finding_links
WHERE from_finding_id=$1 OR to_finding_id=$1
ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingLink{}
	for rows.Next() {
		var l FindingLink
		if err := rows.Scan(&l.ID, &l.FromFindingID, &l.ToFindingID, &l.ToAssetID, &l.Kind, &l.Confidence, &l.Source, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// AllFindingLinks returns every attack-path edge in the graph, oldest first — the
// whole edge set with kind/confidence/source intact. Per-path enumeration needs this:
// FindingLinksTouching is per-finding, and the chain-risk walk keeps only the from/to
// ids. Returns an empty slice when there are no links.
func (d *DB) AllFindingLinks() ([]FindingLink, error) {
	rows, err := d.Query(`
SELECT id, from_finding_id, to_finding_id, to_asset_id, kind, confidence, source, created_at
FROM finding_links
ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingLink{}
	for rows.Next() {
		var l FindingLink
		if err := rows.Scan(&l.ID, &l.FromFindingID, &l.ToFindingID, &l.ToAssetID, &l.Kind, &l.Confidence, &l.Source, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// --- ExplorationStore delegators (the agent holds an *ExplorationStore) ---

// AddFindingLink records a finding→finding attack-path edge from the agent/worker
// path. It delegates to DB.AddFindingLink (finding links are keyed by the global
// findings-table id, not by exploration, like AddStandaloneFinding).
func (s *ExplorationStore) AddFindingLink(fromFindingID, toFindingID int64, kind, source string, confidence *float64) (int64, error) {
	return s.db.AddFindingLink(fromFindingID, &toFindingID, nil, kind, source, confidence)
}

// FindingIDByRef resolves a finding reference (id or ref_code) to a findings-table
// id for the agent path, delegating to DB.FindingIDByRef.
func (s *ExplorationStore) FindingIDByRef(ref string) (int64, error) {
	return s.db.FindingIDByRef(ref)
}
