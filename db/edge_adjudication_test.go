package db

import (
	"encoding/json"
	"testing"
)

func fptr(f float64) *float64 { return &f }
func sptr(s string) *string   { return &s }

// seedEdgeTask creates a throwaway task and returns a finding-maker and an
// edge-maker bound to it. The finding-maker stamps severity so candidate ordering
// is testable; the edge-maker asserts a finding→finding link with the given source.
func seedEdgeTask(t *testing.T, d *DB, name string) (mkFinding func(vulnclass, nm, sev string) int64, mkEdge func(from, to int64, source string) int64) {
	t.Helper()
	tk, err := d.CreateTask(name, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mkFinding = func(vulnclass, nm, sev string) int64 {
		id, err := d.AddFinding(tk.ID, 0, vulnclass, nm, sev, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", nm, err)
		}
		return id
	}
	mkEdge = func(from, to int64, source string) int64 {
		id, err := d.AddFindingLink(from, &to, nil, FindingLinkEnables, source, fptr(0.4))
		if err != nil {
			t.Fatalf("add edge %d->%d (%s): %v", from, to, source, err)
		}
		return id
	}
	return mkFinding, mkEdge
}

// Candidates are only heuristic (inferred / inferred_llm) finding→finding edges with
// no adjudication yet; agent- and operator-asserted edges are excluded, as is an edge
// already adjudicated. They come back most-severe-endpoint first.
func TestEdgeAdjudicationCandidates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, mkE := seedEdgeTask(t, d, "edge adj candidates")

	critSrc := mkF("information disclosure", "leaked token", "critical")
	critDst := mkF("broken access control", "admin via token", "critical")
	lowSrc := mkF("xss", "reflected", "low")
	lowDst := mkF("csrf", "state change", "low")

	// Two heuristic edges of differing endpoint severity, plus an agent and an operator
	// edge that must NOT be candidates.
	critLink := mkE(critSrc, critDst, FindingLinkSourceInferredLLM)
	lowLink := mkE(lowSrc, lowDst, FindingLinkSourceInferred)
	_ = mkE(critSrc, lowDst, FindingLinkSourceAgent)    // agent — excluded
	_ = mkE(lowSrc, critDst, FindingLinkSourceOperator) // operator — excluded

	cands, err := d.EdgeAdjudicationCandidates(0)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[int64]int{}
	for i, c := range cands {
		pos[c.LinkID] = i + 1 // 1-based; 0 means absent
	}
	if pos[critLink] == 0 || pos[lowLink] == 0 {
		t.Fatalf("heuristic edges missing from candidates: crit=%d low=%d", pos[critLink], pos[lowLink])
	}
	// Severity ordering: the critical-endpoint edge precedes the low one.
	if pos[critLink] > pos[lowLink] {
		t.Errorf("critical edge (pos %d) should precede low edge (pos %d)", pos[critLink], pos[lowLink])
	}
	// Agent and operator edges are not candidates.
	for _, c := range cands {
		if c.Source == FindingLinkSourceAgent || c.Source == FindingLinkSourceOperator {
			t.Errorf("non-heuristic edge %d (source %s) must not be a candidate", c.LinkID, c.Source)
		}
	}
	// Endpoint metadata is carried for the prompt.
	for _, c := range cands {
		if c.LinkID == critLink {
			if c.From.FindingID != critSrc || c.To.FindingID != critDst ||
				c.From.VulnClass != "information disclosure" || c.To.Name != "admin via token" {
				t.Errorf("candidate endpoints = %+v, want from=%d to=%d", c, critSrc, critDst)
			}
		}
	}

	// Once adjudicated, the edge drops out of the candidate backlog.
	if _, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: critLink, Verdict: EdgeVerdictRefuted, Rationale: "unrelated mechanisms"},
	}); err != nil {
		t.Fatal(err)
	}
	cands2, err := d.EdgeAdjudicationCandidates(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cands2 {
		if c.LinkID == critLink {
			t.Error("adjudicated edge should not reappear as a candidate")
		}
	}
}

// Save is idempotent (an identical re-run adds no row) but keeps a changed verdict as
// new history; confidence is clamped, a bad kind drops to nil, and a malformed verdict
// is skipped without failing the batch.
func TestSaveEdgeAdjudicationsIdempotentAndValidating(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, mkE := seedEdgeTask(t, d, "edge adj save")
	link := mkE(mkF("x", "src", "high"), mkF("y", "dst", "high"), FindingLinkSourceInferred)

	count := func() int {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM finding_link_adjudication WHERE finding_link_id=$1`, link).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// First save: confidence over 1 is clamped; a bad kind drops to nil.
	saved, considered, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: link, Verdict: EdgeVerdictConfirmed, Confidence: fptr(1.5),
			Kind: sptr("not_a_kind"), Rationale: "cited bridge", Model: "m1"},
	})
	if err != nil || saved != 1 || considered != 1 {
		t.Fatalf("first save = (%d,%d,%v), want (1,1,nil)", saved, considered, err)
	}
	latest, err := d.LatestEdgeAdjudication(link)
	if err != nil || latest == nil {
		t.Fatalf("latest = (%+v,%v)", latest, err)
	}
	if latest.Confidence == nil || *latest.Confidence != 1.0 {
		t.Errorf("confidence = %v, want clamped to 1.0", latest.Confidence)
	}
	if latest.Kind != nil {
		t.Errorf("kind = %v, want nil (bad kind dropped)", latest.Kind)
	}

	// Identical re-run: no new row.
	if saved, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: link, Verdict: EdgeVerdictConfirmed, Confidence: fptr(1.5),
			Kind: sptr("not_a_kind"), Rationale: "cited bridge", Model: "m1"},
	}); err != nil || saved != 0 {
		t.Fatalf("idempotent re-run saved=%d (err %v), want 0", saved, err)
	}
	if count() != 1 {
		t.Fatalf("row count = %d after identical re-run, want 1", count())
	}

	// A changed verdict is appended as new history; latest reflects it.
	if saved, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: link, Verdict: EdgeVerdictRevised, Confidence: fptr(0.8),
			Kind: sptr("pivots_to"), Rationale: "real but a pivot", Model: "m1"},
	}); err != nil || saved != 1 {
		t.Fatalf("changed verdict saved=%d (err %v), want 1", saved, err)
	}
	if count() != 2 {
		t.Fatalf("row count = %d after change, want 2 (history retained)", count())
	}
	latest, _ = d.LatestEdgeAdjudication(link)
	if latest.Verdict != EdgeVerdictRevised || latest.Kind == nil || *latest.Kind != FindingLinkPivotsTo {
		t.Errorf("latest = %+v, want revised/pivots_to", latest)
	}

	// Malformed proposals are skipped, never failing the batch.
	saved, considered, err = d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: link, Verdict: "bogus", Rationale: "x"},   // unknown verdict
		{FindingLinkID: 0, Verdict: EdgeVerdictConfirmed},         // bad link id
		{FindingLinkID: 999999999, Verdict: EdgeVerdictConfirmed}, // nonexistent link
	})
	if err != nil || saved != 0 || considered != 0 {
		t.Fatalf("malformed batch = (%d,%d,%v), want (0,0,nil)", saved, considered, err)
	}
}

// The effective graph applies the latest adjudication: confirmed/revised overlay the
// heuristic values (raw preserved), refuted edges are excluded, un-adjudicated edges
// pass through, and the newest adjudication wins.
func TestEffectiveFindingLinks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, mkE := seedEdgeTask(t, d, "effective links")
	a := mkF("info", "a", "high")
	b := mkF("bac", "b", "high")
	c := mkF("ssrf", "c", "high")
	e := mkF("rce", "e", "high")

	confirmedLink := mkE(a, b, FindingLinkSourceInferred)  // confirmed, conf upgraded
	refutedLink := mkE(a, c, FindingLinkSourceInferred)    // refuted, excluded
	revisedLink := mkE(b, e, FindingLinkSourceInferredLLM) // revised kind
	rawLink := mkE(c, e, FindingLinkSourceInferred)        // un-adjudicated passthrough

	if _, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: confirmedLink, Verdict: EdgeVerdictConfirmed, Confidence: fptr(0.9), Rationale: "bridge cited"},
		{FindingLinkID: refutedLink, Verdict: EdgeVerdictRefuted, Rationale: "anonymous exploit, no dep"},
		{FindingLinkID: revisedLink, Verdict: EdgeVerdictRevised, Kind: sptr("escalates"), Confidence: fptr(0.7), Rationale: "escalation not enablement"},
	}); err != nil {
		t.Fatal(err)
	}
	// Latest-wins: a second adjudication supersedes the first on the confirmed edge.
	if _, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: confirmedLink, Verdict: EdgeVerdictConfirmed, Confidence: fptr(0.95), Rationale: "re-reviewed"},
	}); err != nil {
		t.Fatal(err)
	}

	eff, err := d.EffectiveFindingLinks()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]EffectiveFindingLink{}
	for _, l := range eff {
		byID[l.ID] = l
	}

	// Refuted edge is excluded entirely.
	if _, ok := byID[refutedLink]; ok {
		t.Error("refuted edge must be excluded from the effective graph")
	}

	// Confirmed edge: effective confidence is the latest (0.95); raw heuristic preserved.
	cf, ok := byID[confirmedLink]
	if !ok {
		t.Fatal("confirmed edge missing from effective graph")
	}
	if !cf.Adjudicated || cf.Verdict != EdgeVerdictConfirmed {
		t.Errorf("confirmed edge = adj %v verdict %q, want true/confirmed", cf.Adjudicated, cf.Verdict)
	}
	if cf.Confidence == nil || *cf.Confidence != 0.95 {
		t.Errorf("effective confidence = %v, want 0.95 (latest)", cf.Confidence)
	}
	if cf.RawConfidence == nil || *cf.RawConfidence != 0.4 {
		t.Errorf("raw confidence = %v, want 0.4 preserved", cf.RawConfidence)
	}
	if cf.Kind != FindingLinkEnables { // kind unchanged by a confirm
		t.Errorf("confirmed edge kind = %q, want enables", cf.Kind)
	}

	// Revised edge: kind overlaid, raw kind preserved.
	rv := byID[revisedLink]
	if rv.Kind != FindingLinkEscalates {
		t.Errorf("revised effective kind = %q, want escalates", rv.Kind)
	}
	if rv.RawKind != FindingLinkEnables {
		t.Errorf("revised raw kind = %q, want enables preserved", rv.RawKind)
	}
	if rv.Confidence == nil || *rv.Confidence != 0.7 {
		t.Errorf("revised effective confidence = %v, want 0.7", rv.Confidence)
	}

	// Un-adjudicated edge: passthrough, not marked adjudicated.
	rw := byID[rawLink]
	if rw.Adjudicated || rw.Verdict != "" {
		t.Errorf("un-adjudicated edge = adj %v verdict %q, want false/empty", rw.Adjudicated, rw.Verdict)
	}
	if rw.Confidence == nil || *rw.Confidence != 0.4 {
		t.Errorf("passthrough confidence = %v, want 0.4", rw.Confidence)
	}
}

// cited_evidence round-trips as JSON through save and LatestEdgeAdjudication.
func TestEdgeAdjudicationCitedEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, mkE := seedEdgeTask(t, d, "edge adj evidence")
	link := mkE(mkF("x", "src", "high"), mkF("y", "dst", "high"), FindingLinkSourceInferred)

	cited := json.RawMessage(`{"request":"binding:proof","note":"token replayed downstream"}`)
	if _, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: link, Verdict: EdgeVerdictConfirmed, Rationale: "token replayed", CitedEvidence: cited},
	}); err != nil {
		t.Fatal(err)
	}
	latest, err := d.LatestEdgeAdjudication(link)
	if err != nil || latest == nil {
		t.Fatalf("latest = (%+v,%v)", latest, err)
	}
	var got map[string]string
	if err := json.Unmarshal(latest.CitedEvidence, &got); err != nil {
		t.Fatalf("cited_evidence not valid JSON: %v (%q)", err, string(latest.CitedEvidence))
	}
	if got["note"] != "token replayed downstream" {
		t.Errorf("cited_evidence = %v, want the note preserved", got)
	}
}
