package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Evidence-grounded edge adjudication, data layer (migration
// 0045_finding_link_adjudication).
//
// The causal graph is almost entirely heuristic: finding_links edges are
// overwhelmingly source='inferred' / 'inferred_llm' at confidence 0.3-0.4, derived
// from keyword/category passes and never checked against the proof of either
// endpoint. An ADJUDICATION overlays one such edge with a low-authority judge's
// verdict after it reads both endpoints' proof — confirmed / refuted / revised —
// without deleting or mutating the raw edge, so the heuristic assertion and the
// judge's verdict are both auditable.
//
// This file is the transport-independent half: the overlay model, an idempotent
// persist (SaveEdgeAdjudications), the effective-edge reader downstream consumers
// switch to (EffectiveFindingLinks), and the candidate query the judge runs over
// (EdgeAdjudicationCandidates). The prompt construction and the provider-agnostic
// LLM call live in the server layer (Phase B), so this half unit-tests with canned
// verdicts.

// Edge-adjudication verdicts (finding_link_adjudication.verdict). Mirrors the CHECK
// in migration 0045.
const (
	// EdgeVerdictConfirmed: the proof shows A's outcome supplies a precondition B's
	// exploit consumed — upgrade confidence, keep the edge.
	EdgeVerdictConfirmed = "confirmed"
	// EdgeVerdictRefuted: the proof shows no such dependency (unrelated mechanisms) —
	// consumers exclude the edge from the effective graph.
	EdgeVerdictRefuted = "refuted"
	// EdgeVerdictRevised: the dependency is real but the KIND was wrong — change it.
	EdgeVerdictRevised = "revised"
)

// maxEdgeRationale bounds a stored adjudication rationale; the judge emits it as
// free text, so cap it rather than trust its length.
const maxEdgeRationale = 4000

// notRefutedPredicate is a SQL boolean over a finding_links row aliased `l`: true
// unless the edge's LATEST adjudication verdict is 'refuted'. The evidence-grounded
// judge refuted the edge, so it must stop driving the consumers of the graph —
// attack-path risk uplift, the credential-dependency retest guard, and chain
// ordering (Phase C). With no adjudication the COALESCE yields ” (kept), so splicing
// this into a query is a NO-OP until the adjudicator has run. It is the SQL counterpart
// of EffectiveFindingLinks' refuted-exclusion for callers that read finding_links
// directly rather than through that reader. The table MUST be aliased `l`.
const notRefutedPredicate = `COALESCE((SELECT a.verdict FROM finding_link_adjudication a WHERE a.finding_link_id = l.id ORDER BY a.id DESC LIMIT 1), '') <> 'refuted'`

// defaultEdgeAdjudicationCandidates caps how many edges the judge considers when the
// caller passes no limit; the query orders most-severe first so the edges that most
// affect attack-path risk survive the cap. Mirrors defaultChainCandidates.
const defaultEdgeAdjudicationCandidates = 300

// ValidEdgeVerdict reports whether s is a known adjudication verdict.
func ValidEdgeVerdict(s string) bool {
	switch s {
	case EdgeVerdictConfirmed, EdgeVerdictRefuted, EdgeVerdictRevised:
		return true
	}
	return false
}

// EdgeAdjudication is one overlay verdict on a finding_links edge: the judge read
// both endpoints' proof and rendered Verdict, optionally revising the edge's
// Confidence and/or Kind, citing the bridging (or missing) evidence in Rationale.
// Kind is nil unless the verdict changed it (a revised edge); Confidence is nil when
// the judge gave no number.
type EdgeAdjudication struct {
	ID            int64
	FindingLinkID int64
	Verdict       string   // confirmed | refuted | revised
	Confidence    *float64 // adjudicated_confidence; nil = not given
	Kind          *string  // adjudicated_kind; nil = unchanged
	Rationale     string
	CitedEvidence json.RawMessage // request/response/control refs; nil = none
	Model         string
	CreatedAt     time.Time
}

// EdgeVerdict is one proposed adjudication to persist: the judge's verdict on a
// specific finding_links edge, with the evidence-grounded confidence/kind it settled
// on and the rationale citing the proof. It is the input SaveEdgeAdjudications
// consumes; the server-half parser (Phase B) produces it from the model reply.
type EdgeVerdict struct {
	FindingLinkID int64
	Verdict       string
	Confidence    *float64 // adjudicated confidence (0..1); nil = leave as-is
	Kind          *string  // adjudicated kind; nil = unchanged (set for a revised edge)
	Rationale     string
	CitedEvidence json.RawMessage // nil = none
	Model         string
}

// clampConfidence bounds a judge-supplied confidence into [0,1] when set, leaving nil
// untouched. A nonsensical value (a model artifact) is clamped rather than dropped, so
// a confirmed edge never silently loses its verdict over an out-of-range number.
func clampConfidence(c *float64) *float64 {
	if c == nil {
		return nil
	}
	v := *c
	if v < 0 {
		v = 0
	} else if v > 1 {
		v = 1
	}
	return &v
}

// normalizeAdjudicatedKind validates a judge-supplied kind: a recognized kind is kept,
// anything else (including empty) becomes nil — a bad kind drops to "no kind change"
// rather than losing the whole verdict. Mirrors how SaveLLMChainLinks degrades an
// unrecognized kind rather than discarding the edge.
func normalizeAdjudicatedKind(k *string) *string {
	if k == nil {
		return nil
	}
	s := strings.ToLower(strings.TrimSpace(*k))
	if !ValidFindingLinkKind(s) {
		return nil
	}
	return &s
}

func sameConfidence(a, b *float64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameKind(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// SaveEdgeAdjudications persists proposed verdicts as overlay rows on their edges. It
// is idempotent and append-only: a verdict identical to the edge's latest adjudication
// (same verdict, confidence, kind, model) is skipped, so re-running the judge adds no
// duplicate audit rows, while a genuinely changed verdict is inserted as new history
// (latest wins). Confidence is clamped to [0,1]; an unrecognized kind drops to nil; a
// verdict naming a nonexistent or non-positive link, or an unknown verdict value, is
// skipped (never fails the batch). saved is the net new overlay rows; considered is
// the number of well-formed verdicts it evaluated.
func (d *DB) SaveEdgeAdjudications(verdicts []EdgeVerdict) (saved, considered int, err error) {
	for _, v := range verdicts {
		if v.FindingLinkID <= 0 || !ValidEdgeVerdict(v.Verdict) {
			continue // malformed proposal — skip, don't fail the batch
		}
		// Drop a verdict for an edge that no longer exists (deleted mid-run) rather than
		// letting one stale FK violation abort every other verdict in the batch.
		exists, err := d.findingLinkExists(v.FindingLinkID)
		if err != nil {
			return saved, considered, err
		}
		if !exists {
			continue
		}
		considered++

		conf := clampConfidence(v.Confidence)
		kind := normalizeAdjudicatedKind(v.Kind)
		model := strings.TrimSpace(v.Model)

		// Idempotency: skip when the edge's latest adjudication already says the same
		// thing. A changed verdict is inserted as new history.
		latest, err := d.LatestEdgeAdjudication(v.FindingLinkID)
		if err != nil {
			return saved, considered, err
		}
		if latest != nil && latest.Verdict == v.Verdict && latest.Model == model &&
			sameConfidence(latest.Confidence, conf) && sameKind(latest.Kind, kind) {
			continue
		}

		rationale := strings.TrimSpace(v.Rationale)
		if len(rationale) > maxEdgeRationale {
			rationale = strings.TrimSpace(rationale[:maxEdgeRationale])
		}
		var cited any
		if len(v.CitedEvidence) > 0 {
			cited = []byte(v.CitedEvidence)
		}
		var modelArg any
		if model != "" {
			modelArg = model
		}
		if _, err := d.Exec(`
INSERT INTO finding_link_adjudication
    (finding_link_id, verdict, adjudicated_confidence, adjudicated_kind, rationale, cited_evidence, model)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			v.FindingLinkID, v.Verdict, conf, kind, rationale, cited, modelArg); err != nil {
			return saved, considered, err
		}
		saved++
	}
	return saved, considered, nil
}

// findingLinkExists reports whether a finding_links row with the given id is present.
func (d *DB) findingLinkExists(linkID int64) (bool, error) {
	var one int
	err := d.QueryRow(`SELECT 1 FROM finding_links WHERE id=$1`, linkID).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// LatestEdgeAdjudication returns the newest adjudication overlaying the given edge, or
// (nil, nil) when the edge has never been adjudicated. "Newest" is the highest id (the
// idx_fla_link index serves it as a top-1).
func (d *DB) LatestEdgeAdjudication(linkID int64) (*EdgeAdjudication, error) {
	if linkID <= 0 {
		return nil, nil
	}
	var (
		a     EdgeAdjudication
		conf  sql.NullFloat64
		kind  sql.NullString
		model sql.NullString
		cited []byte
	)
	err := d.QueryRow(`
SELECT id, finding_link_id, verdict, adjudicated_confidence, adjudicated_kind, rationale, cited_evidence, model, created_at
FROM finding_link_adjudication
WHERE finding_link_id=$1
ORDER BY id DESC
LIMIT 1`, linkID).
		Scan(&a.ID, &a.FindingLinkID, &a.Verdict, &conf, &kind, &a.Rationale, &cited, &model, &a.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if conf.Valid {
		a.Confidence = &conf.Float64
	}
	if kind.Valid {
		a.Kind = &kind.String
	}
	if model.Valid {
		a.Model = model.String
	}
	if len(cited) > 0 {
		a.CitedEvidence = json.RawMessage(cited)
	}
	return &a, nil
}

// EffectiveFindingLink is one attack-path edge with its latest adjudication applied:
// Kind and Confidence (embedded via FindingLink) hold the EFFECTIVE values the graph
// should be reasoned over, while RawKind/RawConfidence preserve the heuristic
// assertion for audit. Refuted edges are excluded from EffectiveFindingLinks entirely,
// so a result here is always a live edge.
type EffectiveFindingLink struct {
	FindingLink          // Kind/Confidence overwritten with the effective (post-overlay) values
	Adjudicated   bool   // an adjudication overlays this edge (always a confirmed/revised one here)
	Verdict       string // "" when un-adjudicated; else "confirmed" or "revised"
	RawKind       string // the heuristic kind before any overlay
	RawConfidence *float64
}

// EffectiveFindingLinks returns every attack-path edge overlaid with its latest
// adjudication — the graph downstream consumers (chain-risk uplift, the
// credential-dependency retest guard, chain-retest ordering) should read instead of
// the raw finding_links. For each edge: a 'confirmed' or 'revised' adjudication
// applies its adjudicated_confidence (when set) and adjudicated_kind (when set) over
// the heuristic values; a 'refuted' edge is EXCLUDED; an un-adjudicated edge passes
// through at its heuristic confidence. Oldest first, matching AllFindingLinks.
func (d *DB) EffectiveFindingLinks() ([]EffectiveFindingLink, error) {
	rows, err := d.Query(`
SELECT l.id, l.from_finding_id, l.to_finding_id, l.to_asset_id, l.kind, l.confidence, l.source, l.created_at,
       a.verdict, a.adjudicated_confidence, a.adjudicated_kind
FROM finding_links l
LEFT JOIN LATERAL (
    SELECT verdict, adjudicated_confidence, adjudicated_kind
    FROM finding_link_adjudication fa
    WHERE fa.finding_link_id = l.id
    ORDER BY fa.id DESC
    LIMIT 1
) a ON true
WHERE a.verdict IS NULL OR a.verdict <> 'refuted'
ORDER BY l.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []EffectiveFindingLink{}
	for rows.Next() {
		var (
			e       EffectiveFindingLink
			verdict sql.NullString
			adjConf sql.NullFloat64
			adjKind sql.NullString
		)
		if err := rows.Scan(
			&e.ID, &e.FromFindingID, &e.ToFindingID, &e.ToAssetID, &e.Kind, &e.Confidence, &e.Source, &e.CreatedAt,
			&verdict, &adjConf, &adjKind,
		); err != nil {
			return nil, err
		}
		// Preserve the heuristic assertion before overlaying effective values.
		e.RawKind = e.Kind
		e.RawConfidence = e.Confidence
		if verdict.Valid {
			e.Adjudicated = true
			e.Verdict = verdict.String
			if adjConf.Valid {
				c := adjConf.Float64
				e.Confidence = &c
			}
			if adjKind.Valid {
				e.Kind = adjKind.String
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AdjEndpoint is one end of a candidate edge, as the judge sees it before the proof is
// assembled: enough to identify the finding and reason about severity/class without
// the full report. The server half (Phase B) attaches each endpoint's proof traffic.
type AdjEndpoint struct {
	FindingID int64
	RefCode   string
	Severity  string
	VulnClass string
	Name      string
}

// EdgeAdjudicationCandidate is one heuristic finding→finding edge awaiting review: the
// edge (link id, kind, heuristic confidence, source) plus both endpoints' identifying
// metadata. Only finding→finding edges are candidates — an edge to an asset has no "B's
// proof" to compare against, so there is nothing to adjudicate.
type EdgeAdjudicationCandidate struct {
	LinkID     int64
	Kind       string
	Confidence *float64
	Source     string
	From       AdjEndpoint
	To         AdjEndpoint
}

// EdgeAdjudicationCandidates returns heuristic finding→finding edges that have not yet
// been adjudicated, most-severe first (by the more-severe of the two endpoints) and
// capped at limit (defaultEdgeAdjudicationCandidates when limit <= 0). Only
// source='inferred' / 'inferred_llm' edges are candidates — agent- and
// operator-asserted edges carry their own authority and need no evidence check. An edge
// already carrying any adjudication is excluded, so a re-run proposes only the backlog.
// Mirrors ChainReasonCandidates.
func (d *DB) EdgeAdjudicationCandidates(limit int) ([]EdgeAdjudicationCandidate, error) {
	if limit <= 0 {
		limit = defaultEdgeAdjudicationCandidates
	}
	const sevRank = `CASE lower(COALESCE(%s, '')) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`
	q := fmt.Sprintf(`
SELECT l.id, l.kind, l.confidence, l.source,
       ff.id, COALESCE(ff.ref_code, ''), COALESCE(ff.severity, ''), COALESCE(ff.vulnclass, ''), COALESCE(ff.name, ''),
       tf.id, COALESCE(tf.ref_code, ''), COALESCE(tf.severity, ''), COALESCE(tf.vulnclass, ''), COALESCE(tf.name, '')
FROM finding_links l
JOIN findings ff ON ff.id = l.from_finding_id
JOIN findings tf ON tf.id = l.to_finding_id
WHERE l.to_finding_id IS NOT NULL
  AND l.source IN ('inferred', 'inferred_llm')
  AND NOT EXISTS (SELECT 1 FROM finding_link_adjudication a WHERE a.finding_link_id = l.id)
ORDER BY LEAST(%s, %s), l.id
LIMIT $1`,
		fmt.Sprintf(sevRank, "ff.severity"), fmt.Sprintf(sevRank, "tf.severity"))
	rows, err := d.Query(q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []EdgeAdjudicationCandidate{}
	for rows.Next() {
		var c EdgeAdjudicationCandidate
		if err := rows.Scan(
			&c.LinkID, &c.Kind, &c.Confidence, &c.Source,
			&c.From.FindingID, &c.From.RefCode, &c.From.Severity, &c.From.VulnClass, &c.From.Name,
			&c.To.FindingID, &c.To.RefCode, &c.To.Severity, &c.To.VulnClass, &c.To.Name,
		); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
