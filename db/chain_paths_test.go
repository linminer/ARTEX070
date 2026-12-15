package db

import (
	"fmt"
	"testing"
)

// --- pure enumeration tests (no database) ---

func node(id int64, sev string) AttackPathNode {
	return AttackPathNode{ID: id, RefCode: fmt.Sprintf("ARTEX-F-%06d", id), Name: fmt.Sprintf("f%d", id), Severity: sev}
}

func link(from, to int64, kind string) FindingLink {
	t := to
	return FindingLink{FromFindingID: from, ToFindingID: &t, Kind: kind}
}

// TestFindingExcludedFromChains pins the exclusion predicate that both
// attack-path enumeration and the chain-risk uplift rely on: remediated/redundant
// statuses leave the graph, while ignored and risk_accepted (still present and
// exploitable) stay in it. Pure — no database needed.
func TestFindingExcludedFromChains(t *testing.T) {
	cases := []struct {
		status string
		want   bool
	}{
		{FindingFixed, true},
		{FindingResolved, true},
		{FindingFalsePositive, true},
		{FindingDuplicate, true},
		{FindingIgnored, false},      // not being fixed, but still exploitable
		{FindingRiskAccepted, false}, // accepted, but the vuln is still present
		{FindingPending, false},
		{FindingInProgress, false},
		{FindingConfirmed, false},
		{"", false},
		{"nonsense", false},
	}
	for _, c := range cases {
		if got := findingExcludedFromChains(c.status); got != c.want {
			t.Errorf("findingExcludedFromChains(%q) = %v, want %v", c.status, got, c.want)
		}
	}
}

// TestEnumerateAttackPathsExcludedNodeSevers proves that omitting a finding from the
// node set (what AttackPaths does for a fixed/resolved/false-positive/duplicate
// finding) severs every chain that ran through it. Pure — no database needed.
func TestEnumerateAttackPathsExcludedNodeSevers(t *testing.T) {
	// a(1) → b(2) → c(3).
	links := []FindingLink{
		link(1, 2, FindingLinkEnables),
		link(2, 3, FindingLinkPivotsTo),
	}

	// Baseline: with all three nodes present there is one full a→b→c path.
	full := map[int64]AttackPathNode{1: node(1, "critical"), 2: node(2, "medium"), 3: node(3, "high")}
	if rep := enumerateAttackPaths(links, full); len(rep.Paths) != 1 || len(rep.Paths[0].Nodes) != 3 {
		t.Fatalf("baseline: want one 3-node path, got %+v", rep.Paths)
	}

	// Omit b (id 2) from the node set: has() is false for it, so both edges touching
	// it are dropped. The chain severs — b never appears, and a (whose only edge was
	// a→b) can no longer start a path, so no path survives.
	pruned := map[int64]AttackPathNode{1: node(1, "critical"), 3: node(3, "high")}
	rep := enumerateAttackPaths(links, pruned)
	for _, p := range rep.Paths {
		for _, n := range p.Nodes {
			if n.ID == 2 {
				t.Errorf("excluded node 2 still on a path: %+v", p.Nodes)
			}
			if n.ID == 1 {
				t.Errorf("node 1 still starts a path after its only downstream (2) was excluded: %+v", p.Nodes)
			}
		}
	}
	if len(rep.Paths) != 0 {
		t.Errorf("want no paths once the middle node is excluded, got %d: %+v", len(rep.Paths), rep.Paths)
	}
}

func TestEnumerateAttackPaths(t *testing.T) {
	nodes := map[int64]AttackPathNode{
		1: node(1, "critical"),
		2: node(2, "medium"),
		3: node(3, "high"),
		4: node(4, "low"),
	}
	links := []FindingLink{
		link(1, 2, FindingLinkEnables),
		link(2, 3, FindingLinkPivotsTo),
		link(1, 4, FindingLinkEnables),
	}
	rep := enumerateAttackPaths(links, nodes)

	if len(rep.Paths) != 2 {
		t.Fatalf("got %d paths, want 2: %+v", len(rep.Paths), rep.Paths)
	}
	if rep.Truncated {
		t.Error("should not be truncated")
	}

	// Worst-severity-then-length ordering: both paths are critical, so the longer
	// (1→2→3) comes first.
	p0 := rep.Paths[0]
	if len(p0.Nodes) != 3 || p0.Nodes[0].ID != 1 || p0.Nodes[2].ID != 3 {
		t.Fatalf("path0 nodes wrong: %+v", p0.Nodes)
	}
	if p0.Severity != "critical" {
		t.Errorf("path0 severity = %q, want critical (worst on path)", p0.Severity)
	}
	if p0.WeakestLink != "ARTEX-F-000002" || p0.WeakestSeverity != "medium" {
		t.Errorf("path0 weakest link = %q/%q, want ARTEX-F-000002/medium (least severe node)", p0.WeakestLink, p0.WeakestSeverity)
	}
	if p0.Entry != "ARTEX-F-000001" || p0.Objective != "ARTEX-F-000003" {
		t.Errorf("path0 entry/objective = %q/%q", p0.Entry, p0.Objective)
	}
	if p0.Length != 2 || len(p0.Kinds) != 2 || p0.Kinds[0] != FindingLinkEnables || p0.Kinds[1] != FindingLinkPivotsTo {
		t.Errorf("path0 length/kinds wrong: len=%d kinds=%v", p0.Length, p0.Kinds)
	}

	p1 := rep.Paths[1]
	if len(p1.Nodes) != 2 || p1.Nodes[1].ID != 4 || p1.WeakestLink != "ARTEX-F-000004" {
		t.Errorf("path1 wrong: nodes=%+v weakest=%q", p1.Nodes, p1.WeakestLink)
	}

	// Keystone: finding 1 lies on both paths.
	if len(rep.Keystones) != 1 || rep.Keystones[0].ID != 1 || rep.Keystones[0].PathCount != 2 {
		t.Errorf("keystones = %+v, want finding 1 on 2 paths", rep.Keystones)
	}
}

func TestEnumerateAttackPathsCycleSafe(t *testing.T) {
	nodes := map[int64]AttackPathNode{1: node(1, "high"), 2: node(2, "medium"), 3: node(3, "low")}
	links := []FindingLink{
		link(1, 2, FindingLinkEnables),
		link(2, 3, FindingLinkPivotsTo),
		link(3, 2, FindingLinkPivotsTo), // back-edge forms a 2↔3 cycle
	}
	rep := enumerateAttackPaths(links, nodes) // must terminate
	if len(rep.Paths) == 0 {
		t.Fatal("cycle graph should still yield a path from entry 1")
	}
	for _, p := range rep.Paths {
		seen := map[int64]bool{}
		for _, n := range p.Nodes {
			if seen[n.ID] {
				t.Errorf("path revisits a node (not simple): %+v", p.Nodes)
			}
			seen[n.ID] = true
		}
	}
}

func TestEnumerateAttackPathsDedupParallelEdges(t *testing.T) {
	nodes := map[int64]AttackPathNode{1: node(1, "high"), 2: node(2, "low")}
	links := []FindingLink{
		link(1, 2, FindingLinkEnables),
		link(1, 2, FindingLinkPivotsTo), // parallel edge, same direction
	}
	rep := enumerateAttackPaths(links, nodes)
	if len(rep.Paths) != 1 {
		t.Errorf("parallel edges should collapse to one path, got %d", len(rep.Paths))
	}
}

// --- DB-backed test (skip when Postgres is unavailable) ---

func TestAttackPaths(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("attack paths", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(severity, name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, "vc", name, severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}
	a := mk("critical", "entry rce")
	b := mk("medium", "mid creds")
	c := mk("high", "deep admin")

	if _, err := d.AddFindingLink(a, &b, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFindingLink(b, &c, nil, FindingLinkPivotsTo, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}

	rep, err := d.AttackPaths()
	if err != nil {
		t.Fatal(err)
	}

	// The shared test DB may hold other findings/links; find the path we created.
	var mine *AttackPath
	for i := range rep.Paths {
		if len(rep.Paths[i].Nodes) == 3 && rep.Paths[i].Nodes[0].ID == a {
			mine = &rep.Paths[i]
			break
		}
	}
	if mine == nil {
		t.Fatalf("did not find the a→b→c path among %d paths", len(rep.Paths))
	}
	if mine.Nodes[2].ID != c {
		t.Errorf("path objective = finding %d, want %d", mine.Nodes[2].ID, c)
	}
	if mine.Severity != "critical" {
		t.Errorf("path severity = %q, want critical", mine.Severity)
	}
	wantWeak := fmt.Sprintf("ARTEX-F-%06d", b)
	if mine.WeakestLink != wantWeak || mine.WeakestSeverity != "medium" {
		t.Errorf("weakest link = %q/%q, want %q/medium (the medium is the cheapest cut)", mine.WeakestLink, mine.WeakestSeverity, wantWeak)
	}
	if mine.Entry != fmt.Sprintf("ARTEX-F-%06d", a) {
		t.Errorf("entry = %q, want a's ref", mine.Entry)
	}
}

func TestAttackPathsExcludeFixedFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("attack paths exclude fixed", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(severity, name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, "vc", name, severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}
	a := mk("critical", "entry rce fixedtest")
	b := mk("medium", "mid creds fixedtest")
	c := mk("high", "deep admin fixedtest")

	if _, err := d.AddFindingLink(a, &b, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFindingLink(b, &c, nil, FindingLinkPivotsTo, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}

	// Mark the middle finding fixed: it is no longer a live step, so the chain must
	// break there — neither b (nor the a→b→c path through it) may appear.
	if _, err := d.SetFindingStatus(b, FindingFixed); err != nil {
		t.Fatal(err)
	}

	rep, err := d.AttackPaths()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Paths {
		for _, n := range p.Nodes {
			if n.ID == b {
				t.Errorf("fixed finding %d still appears on an attack path: %+v", b, p.Nodes)
			}
			if n.ID == a {
				// a's only edge was a→b; with b gone, a can no longer start a path.
				t.Errorf("finding a (%d) still on a path after its only downstream was fixed: %+v", a, p.Nodes)
			}
		}
	}
	for _, k := range rep.Keystones {
		if k.ID == b {
			t.Errorf("fixed finding %d still listed as a keystone", b)
		}
	}
}
