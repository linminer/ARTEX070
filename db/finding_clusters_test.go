package db

import "testing"

// ClusterCandidates returns active, VERIFIED findings most-severe first; an unverified
// finding is excluded. (Company scoping is delegated to the shared findings filter, which
// has its own tests; this exercises the verified/active/ordering wiring instance-wide.)
func TestClusterCandidates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, _ := seedEdgeTask(t, d, "cluster candidates")
	vHigh := mkF("broken auth", "weak login", "high")
	vCrit := mkF("sqli", "dump", "critical")
	unver := mkF("xss", "reflected", "high")

	if err := d.SetFindingVerification(vHigh, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(vCrit, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	// unver is left unverified → must not be a candidate.

	cands, err := d.ClusterCandidates(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[int64]int{}
	for i, c := range cands {
		pos[c.ID] = i + 1
	}
	if pos[vHigh] == 0 || pos[vCrit] == 0 {
		t.Fatalf("verified findings missing from candidates: high=%d crit=%d", pos[vHigh], pos[vCrit])
	}
	if pos[unver] != 0 {
		t.Error("an unverified finding must not be a cluster candidate")
	}
	if pos[vCrit] > pos[vHigh] {
		t.Errorf("critical (pos %d) should precede high (pos %d)", pos[vCrit], pos[vHigh])
	}
}

// SaveClusters persists a cluster with a canonical member, is idempotent on re-run (every
// member already clustered → nothing new), enforces one-cluster-per-finding (a taken
// finding stays put while free co-members form a new cluster), and skips a proposal with
// too few free members. ClustersForCompany / ClusterMembers read it back; dismissed
// clusters are hidden by default.
func TestSaveClustersIdempotentAndConstraint(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, _ := seedEdgeTask(t, d, "cluster save")
	a := mkF("x", "a", "high")
	b := mkF("x", "b", "high")
	c := mkF("x", "c", "critical")
	e := mkF("x", "e", "medium")
	f := mkF("x", "f", "low")

	// First cluster over a,b,c (a is canonical).
	created, members, err := d.SaveClusters(0, []ClusterProposal{
		{Title: "forgeable signature", RootCause: "one flawed URL-signing scheme", MemberFindingIDs: []int64{a, b, c}, Model: "m1"},
	})
	if err != nil || created != 1 || members != 3 {
		t.Fatalf("first save = (%d,%d,%v), want (1,3,nil)", created, members, err)
	}

	clusters, err := d.ClustersForCompany(0, false)
	if err != nil {
		t.Fatal(err)
	}
	var cl *FindingCluster
	for i := range clusters {
		if clusters[i].Title == "forgeable signature" {
			cl = &clusters[i]
		}
	}
	if cl == nil || cl.MemberCount != 3 || cl.Status != ClusterProposed {
		t.Fatalf("cluster = %+v, want 3 members, proposed", cl)
	}
	mem, err := d.ClusterMembers(cl.ID)
	if err != nil || len(mem) != 3 {
		t.Fatalf("members = (%+v,%v), want 3", mem, err)
	}
	if mem[0].FindingID != a || mem[0].Role != ClusterRoleCanonical {
		t.Errorf("first member = %+v, want a as canonical", mem[0])
	}

	// Re-run the exact proposal: every member is already clustered → nothing new.
	if cr, _, err := d.SaveClusters(0, []ClusterProposal{
		{Title: "forgeable signature", RootCause: "one flawed URL-signing scheme", MemberFindingIDs: []int64{a, b, c}},
	}); err != nil || cr != 0 {
		t.Fatalf("idempotent re-run created=%d (err %v), want 0", cr, err)
	}

	// A proposal mixing a taken finding (a) with free ones (e,f): a stays in its cluster,
	// e+f form a new one.
	created, members, err = d.SaveClusters(0, []ClusterProposal{
		{Title: "second family", RootCause: "a different shared defect", MemberFindingIDs: []int64{a, e, f}},
	})
	if err != nil || created != 1 || members != 2 {
		t.Fatalf("second save = (%d,%d,%v), want (1,2,nil) — a excluded as taken", created, members, err)
	}
	// a is still in the first cluster, not the second.
	first, _ := d.ClusterMembers(cl.ID)
	if len(first) != 3 {
		t.Errorf("first cluster now has %d members, want 3 (a not stolen)", len(first))
	}

	// A proposal with fewer than minClusterSize free members is skipped (c is taken).
	if cr, _, err := d.SaveClusters(0, []ClusterProposal{
		{Title: "too small", RootCause: "x", MemberFindingIDs: []int64{c}},
	}); err != nil || cr != 0 {
		t.Errorf("single-member proposal created=%d (err %v), want 0", cr, err)
	}
	// A proposal with no defect named is skipped.
	if cr, _, err := d.SaveClusters(0, []ClusterProposal{
		{Title: "", RootCause: "", MemberFindingIDs: []int64{a, b}},
	}); err != nil || cr != 0 {
		t.Errorf("unnamed proposal created=%d (err %v), want 0", cr, err)
	}

	// Dismissing a cluster hides it by default but not with includeDismissed.
	if _, err := d.Exec(`UPDATE finding_clusters SET status='dismissed' WHERE id=$1`, cl.ID); err != nil {
		t.Fatal(err)
	}
	active, _ := d.ClustersForCompany(0, false)
	for _, x := range active {
		if x.ID == cl.ID {
			t.Error("dismissed cluster should be hidden by default")
		}
	}
	all, _ := d.ClustersForCompany(0, true)
	found := false
	for _, x := range all {
		if x.ID == cl.ID {
			found = true
		}
	}
	if !found {
		t.Error("dismissed cluster should appear with includeDismissed")
	}
}
