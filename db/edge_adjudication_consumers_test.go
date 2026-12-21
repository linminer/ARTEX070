package db

import "testing"

// refute overlays a 'refuted' verdict on an edge, the Phase-C trigger that removes it
// from the graph's consumers.
func refute(t *testing.T, d *DB, linkID int64) {
	t.Helper()
	if _, _, err := d.SaveEdgeAdjudications([]EdgeVerdict{
		{FindingLinkID: linkID, Verdict: EdgeVerdictRefuted, Rationale: "no real dependency"},
	}); err != nil {
		t.Fatal(err)
	}
}

// A refuted credential edge stops driving the credential-dependency retest guard: it
// drops out of both the typed ("up") view and the heuristic working-credentials view.
// An un-refuted edge is unaffected (the no-op property until adjudication runs).
func TestRefutedEdgeDropsFromCredentialGuard(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, _ := seedEdgeTask(t, d, "phase c cred guard")
	dst := mkF("broken access control", "admin via token", "critical")
	typedSrc := mkF("working credential", "leaked token", "high")
	heurSrc := mkF("working credential", "leaked api key", "high")

	typedLink, err := d.AddFindingLink(typedSrc, &dst, nil, FindingLinkEnables, FindingLinkSourceInferred, fptr(0.4))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertLinkCredential(typedLink, "api-token", "typed"); err != nil {
		t.Fatal(err)
	}
	heurLink, err := d.AddFindingLink(heurSrc, &dst, nil, FindingLinkEnables, FindingLinkSourceInferred, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Baseline: typed view sees the typed edge, heuristic view sees the untyped one.
	if typed, err := d.CredentialDependenciesTargeting(dst); err != nil || len(typed) != 1 || typed[0].SourceFindingID != typedSrc {
		t.Fatalf("baseline typed = (%+v,%v), want 1 from %d", typed, err, typedSrc)
	}
	if heur, err := d.CredentialDependencyHeuristicsTargeting(dst); err != nil || len(heur) != 1 || heur[0].SourceFindingID != heurSrc {
		t.Fatalf("baseline heuristic = (%+v,%v), want 1 from %d", heur, err, heurSrc)
	}

	// Refute both edges → both views go empty.
	refute(t, d, typedLink)
	refute(t, d, heurLink)
	if typed, err := d.CredentialDependenciesTargeting(dst); err != nil || len(typed) != 0 {
		t.Errorf("after refute typed = (%+v,%v), want empty", typed, err)
	}
	if heur, err := d.CredentialDependencyHeuristicsTargeting(dst); err != nil || len(heur) != 0 {
		t.Errorf("after refute heuristic = (%+v,%v), want empty", heur, err)
	}
	// And the whole upstream chain for dst is now empty.
	if chain, err := d.CredentialDependencyChain(dst); err != nil || len(chain) != 0 {
		t.Errorf("after refute chain = (%+v,%v), want empty", chain, err)
	}
}

// A refuted edge severs the chain for the attack-path risk uplift (ChainRiskFor) and the
// path enumerator (AttackPaths): the downstream it reached stops counting.
func TestRefutedEdgeSeversChainRiskAndPaths(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, mkE := seedEdgeTask(t, d, "phase c risk")
	a := mkF("info disclosure", "foothold", "high")
	b := mkF("ssrf", "internal reach", "high")
	c := mkF("rce", "shell", "critical")
	_ = mkE(a, b, FindingLinkSourceInferred)   // a -> b
	bc := mkE(b, c, FindingLinkSourceInferred) // b -> c (the edge we refute)

	// Baseline: a reaches both b and c; a path reaches node c.
	risk, err := d.ChainRiskFor([]int64{a})
	if err != nil {
		t.Fatal(err)
	}
	if risk[a].DownstreamCount != 2 {
		t.Fatalf("baseline downstream of a = %d, want 2 (b,c)", risk[a].DownstreamCount)
	}
	rep, err := d.AttackPaths()
	if err != nil {
		t.Fatal(err)
	}
	if !pathsReachNode(rep, c) {
		t.Fatal("baseline: no enumerated path reaches node c")
	}

	// Refute b -> c: a now reaches only b, and no path reaches c (c is isolated).
	refute(t, d, bc)
	risk, err = d.ChainRiskFor([]int64{a})
	if err != nil {
		t.Fatal(err)
	}
	if risk[a].DownstreamCount != 1 {
		t.Errorf("after refute downstream of a = %d, want 1 (b only)", risk[a].DownstreamCount)
	}
	rep, err = d.AttackPaths()
	if err != nil {
		t.Fatal(err)
	}
	if pathsReachNode(rep, c) {
		t.Error("after refute: a path still reaches node c, want it severed")
	}
}

// pathsReachNode reports whether any enumerated attack path contains the given node id.
func pathsReachNode(rep AttackPathReport, id int64) bool {
	for _, p := range rep.Paths {
		for _, n := range p.Nodes {
			if n.ID == id {
				return true
			}
		}
	}
	return false
}
