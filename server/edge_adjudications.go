package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Evidence-grounded edge adjudicator (Phase D): the adjudicated-edges read API, which the
// Edge-adjudication panel on the Attack Paths page renders. Reading the judge's work is
// never gated (only running it is), mirroring how cluster reads are ungated while
// generation is gated.

// adjEndpointDTO is one end of an adjudicated edge as the UI shows it: enough to label the
// edge and link to the finding.
type adjEndpointDTO struct {
	ID       int64  `json:"id"`
	RefCode  string `json:"ref_code,omitempty"`
	Severity string `json:"severity,omitempty"`
	Name     string `json:"name,omitempty"`
}

// adjudicatedEdgeDTO is one heuristic edge beside its latest verdict. raw_kind/
// raw_confidence are the heuristic assertion; verdict/confidence/kind are the judge's
// overlay; refuted edges are included (the point of the view is to show the dropped edges
// too).
type adjudicatedEdgeDTO struct {
	LinkID        int64          `json:"link_id"`
	RawKind       string         `json:"raw_kind"`
	RawConfidence *float64       `json:"raw_confidence,omitempty"`
	Source        string         `json:"source,omitempty"`
	From          adjEndpointDTO `json:"from"`
	To            adjEndpointDTO `json:"to"`
	Verdict       string         `json:"verdict"`
	Confidence    *float64       `json:"confidence,omitempty"`
	Kind          string         `json:"kind,omitempty"`
	Rationale     string         `json:"rationale,omitempty"`
	Model         string         `json:"model,omitempty"`
	CreatedAt     string         `json:"created_at"`
}

// toAdjudicatedEdgeDTO maps a db row to the wire shape. In redacted mode the finding names
// and the judge's rationale are withheld — the rationale cites concrete proof and a name
// can carry a target specific — while the ref codes, severities, verdict, and confidence
// (the legible-and-safe core) are kept, matching the adjudicator's own redaction stance.
func toAdjudicatedEdgeDTO(e db.AdjudicatedEdge, redacted bool) adjudicatedEdgeDTO {
	d := adjudicatedEdgeDTO{
		LinkID:        e.LinkID,
		RawKind:       e.RawKind,
		RawConfidence: e.RawConfidence,
		Source:        e.Source,
		From:          adjEndpointDTO{ID: e.From.FindingID, RefCode: e.From.RefCode, Severity: e.From.Severity, Name: e.From.Name},
		To:            adjEndpointDTO{ID: e.To.FindingID, RefCode: e.To.RefCode, Severity: e.To.Severity, Name: e.To.Name},
		Verdict:       e.Verdict,
		Confidence:    e.Confidence,
		Rationale:     e.Rationale,
		Model:         e.Model,
		CreatedAt:     rfc3339(e.CreatedAt),
	}
	if e.Kind != nil {
		d.Kind = *e.Kind
	}
	if redacted {
		d.From.Name = ""
		d.To.Name = ""
		d.Rationale = ""
	}
	return d
}

// listAdjudicatedEdges returns the adjudicated edges newest-first for the Edge-adjudication
// panel. Optional query param limit caps the listing. Ungated and read-only.
func (s *Server) listAdjudicatedEdges(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	edges, err := s.m.pg.AdjudicatedEdges(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	redacted := s.redactionEnabled()
	out := make([]adjudicatedEdgeDTO, 0, len(edges))
	for _, e := range edges {
		out = append(out, toAdjudicatedEdgeDTO(e, redacted))
	}
	writeJSON(w, 200, out)
}
