package db

import (
	"database/sql"
	"time"
)

// Evidence-grounded edge adjudicator (Phase D): the adjudicated-edges read model for the
// UI. EffectiveFindingLinks (Phase A) is the CONSUMER view — it excludes refuted edges and
// folds the overlay into the effective kind/confidence, which is what the graph should be
// reasoned over. The operator-facing view is the opposite: it wants to SEE the judge's
// work, refuted edges included, with the heuristic assertion beside the verdict. That is
// what AdjudicatedEdges returns.

// defaultAdjudicatedEdges caps the adjudicated-edges listing when the caller gives no
// limit; newest adjudications first, so a just-run pass surfaces at the top.
const defaultAdjudicatedEdges = 500

// AdjudicatedEdge is one heuristic edge beside its latest adjudication, for display: the
// raw edge (kind, heuristic confidence, source), both endpoints' identity, and the
// judge's verdict with its adjudicated confidence/kind and rationale. Refuted edges are
// included — the whole point of the view is to show what the judge decided, the dropped
// edges most of all.
type AdjudicatedEdge struct {
	LinkID        int64
	RawKind       string
	RawConfidence *float64
	Source        string
	From          AdjEndpoint
	To            AdjEndpoint
	Verdict       string
	Confidence    *float64 // adjudicated confidence; nil = none given
	Kind          *string  // adjudicated kind; nil = unchanged (set on a revised edge)
	Rationale     string
	Model         string
	CreatedAt     time.Time
}

// AdjudicatedEdges returns the finding→finding edges that carry an adjudication, each with
// its LATEST verdict, newest first and capped at limit (defaultAdjudicatedEdges when
// limit <= 0). An edge never adjudicated is absent (the listing is of the judge's work,
// not the whole graph). The LATERAL join picks the newest overlay per edge, matching
// LatestEdgeAdjudication.
func (d *DB) AdjudicatedEdges(limit int) ([]AdjudicatedEdge, error) {
	if limit <= 0 {
		limit = defaultAdjudicatedEdges
	}
	rows, err := d.Query(`
SELECT l.id, l.kind, l.confidence, COALESCE(l.source, ''),
       ff.id, COALESCE(ff.ref_code, ''), COALESCE(ff.severity, ''), COALESCE(ff.vulnclass, ''), COALESCE(ff.name, ''),
       tf.id, COALESCE(tf.ref_code, ''), COALESCE(tf.severity, ''), COALESCE(tf.vulnclass, ''), COALESCE(tf.name, ''),
       a.verdict, a.adjudicated_confidence, a.adjudicated_kind, a.rationale, COALESCE(a.model, ''), a.created_at
FROM finding_links l
JOIN findings ff ON ff.id = l.from_finding_id
JOIN findings tf ON tf.id = l.to_finding_id
JOIN LATERAL (
    SELECT verdict, adjudicated_confidence, adjudicated_kind, rationale, model, created_at
    FROM finding_link_adjudication fa
    WHERE fa.finding_link_id = l.id
    ORDER BY fa.id DESC
    LIMIT 1
) a ON true
WHERE l.to_finding_id IS NOT NULL
ORDER BY a.created_at DESC, l.id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AdjudicatedEdge{}
	for rows.Next() {
		var (
			e       AdjudicatedEdge
			rawConf sql.NullFloat64
			adjConf sql.NullFloat64
			adjKind sql.NullString
		)
		if err := rows.Scan(
			&e.LinkID, &e.RawKind, &rawConf, &e.Source,
			&e.From.FindingID, &e.From.RefCode, &e.From.Severity, &e.From.VulnClass, &e.From.Name,
			&e.To.FindingID, &e.To.RefCode, &e.To.Severity, &e.To.VulnClass, &e.To.Name,
			&e.Verdict, &adjConf, &adjKind, &e.Rationale, &e.Model, &e.CreatedAt,
		); err != nil {
			return nil, err
		}
		if rawConf.Valid {
			c := rawConf.Float64
			e.RawConfidence = &c
		}
		if adjConf.Valid {
			c := adjConf.Float64
			e.Confidence = &c
		}
		if adjKind.Valid {
			k := adjKind.String
			e.Kind = &k
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
