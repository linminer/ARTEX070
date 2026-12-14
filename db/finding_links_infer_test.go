package db

import "testing"

// --- pure unit test (no database) ---

func TestEnablingLinkKind(t *testing.T) {
	cases := []struct {
		vulnclass, name string
		wantKind        string
		wantOK          bool
	}{
		{"RCE", "command injection", FindingLinkEnables, true},
		{"working credential", "valid creds", FindingLinkEnables, true},
		{"lateral movement", "pivot host", FindingLinkPivotsTo, true}, // pivot wins
		{"CORS misconfiguration", "cors", "", false},                  // misconfig is not an enabler
		{"data exfiltration", "db dump", "", false},                   // exfiltration is not an enabler
		{"XSS", "reflected xss", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		kind, ok := enablingLinkKind(c.vulnclass, c.name)
		if kind != c.wantKind || ok != c.wantOK {
			t.Errorf("enablingLinkKind(%q,%q) = (%q,%v), want (%q,%v)", c.vulnclass, c.name, kind, ok, c.wantKind, c.wantOK)
		}
	}
}

// --- DB-backed tests (skip when Postgres is unavailable) ---

// seedChainFinding adds a finding node and its findings row to an existing task/
// exploration, returning the node id and the findings-table id. vulnclass drives
// the finding's category (and thus whether InferAttackPathLinks treats it as an
// enabler).
func seedChainFinding(t *testing.T, d *DB, taskID, explorationID int64, vulnclass, name string) (nodeID, findingID int64) {
	t.Helper()
	es := d.Exploration(explorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": name, "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err = d.AddFinding(taskID, nodeID, vulnclass, name, "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return nodeID, findingID
}

// countKind returns how many of the links have the given kind.
func countKind(links []FindingLink, kind string) int {
	n := 0
	for _, l := range links {
		if l.Kind == kind {
			n++
		}
	}
	return n
}

func TestInferAttackPathLinks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("infer test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	// One exploration lineage:
	//   creds ──▶ rce ──▶ xss          (creds, rce are enablers; xss is not)
	//                └──▶ pivot ──▶ esc (pivot is an enabler; esc is not)
	//   misc ──▶ xss                    (misconfig: an ancestor, but NOT an enabler)
	credsNode, credsF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "working credential", "valid creds")
	rceNode, rceF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "RCE", "command injection")
	miscNode, miscF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "CORS misconfiguration", "cors")
	xssNode, xssF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "XSS", "reflected xss")
	pivotNode, pivotF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "lateral movement", "pivot host")
	escNode, escF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "data exfiltration", "db dump")

	es := d.Exploration(tk.ExplorationID)
	link := func(from, to int64) {
		if err := es.Link(from, RelDerivedFrom, to); err != nil {
			t.Fatalf("link %d->%d: %v", from, to, err)
		}
	}
	link(credsNode, rceNode)
	link(rceNode, xssNode)
	link(miscNode, xssNode)
	link(rceNode, pivotNode)
	link(pivotNode, escNode)

	created, scanned, err := d.InferAttackPathLinks()
	if err != nil {
		t.Fatalf("infer: %v", err)
	}
	// This task's six findings are new, and only these carry DAG edges, so the pass
	// creates exactly their eight enabler→finding links (other tests' findings are
	// single-node and yield none). Loose lower bounds keep it robust to residue.
	if scanned < 6 {
		t.Errorf("scanned = %d, want >= 6", scanned)
	}
	if created < 8 {
		t.Errorf("created = %d, want >= 8", created)
	}

	// creds is the chain root (no ancestors): links only OUT, to every enabled
	// descendant — rce, xss, pivot, esc.
	credsLinks, err := d.FindingLinksTouching(credsF)
	if err != nil {
		t.Fatal(err)
	}
	if len(credsLinks) != 4 {
		t.Fatalf("links touching creds = %d, want 4 (outbound to rce,xss,pivot,esc)", len(credsLinks))
	}
	for _, l := range credsLinks {
		if l.FromFindingID != credsF {
			t.Errorf("creds link should originate at creds, got from=%d", l.FromFindingID)
		}
		if l.Source != FindingLinkSourceInferred {
			t.Errorf("source = %q, want inferred", l.Source)
		}
		if l.Confidence == nil || *l.Confidence != inferredLinkConfidence {
			t.Errorf("confidence = %v, want %v", l.Confidence, inferredLinkConfidence)
		}
	}

	// xss is downstream of two enablers (creds, rce) and the non-enabler misc;
	// only the two enablers link in, so exactly two inbound 'enables' edges.
	xssLinks, err := d.FindingLinksTouching(xssF)
	if err != nil {
		t.Fatal(err)
	}
	if len(xssLinks) != 2 {
		t.Fatalf("links touching xss = %d, want 2 (misconfig ancestor must be excluded)", len(xssLinks))
	}
	for _, l := range xssLinks {
		if l.ToFindingID == nil || *l.ToFindingID != xssF || l.Kind != FindingLinkEnables {
			t.Errorf("xss inbound link malformed: to=%v kind=%q", l.ToFindingID, l.Kind)
		}
	}

	// esc is reached via the pivot, so it gets one 'pivots_to' (from pivot) plus two
	// 'enables' (from creds, rce) — the pivot kind is carried through.
	escLinks, err := d.FindingLinksTouching(escF)
	if err != nil {
		t.Fatal(err)
	}
	if len(escLinks) != 3 {
		t.Fatalf("links touching esc = %d, want 3", len(escLinks))
	}
	if got := countKind(escLinks, FindingLinkPivotsTo); got != 1 {
		t.Errorf("esc pivots_to links = %d, want 1 (from the pivot ancestor)", got)
	}

	// misc is neither an enabler nor downstream of one: no links at all.
	miscLinks, err := d.FindingLinksTouching(miscF)
	if err != nil {
		t.Fatal(err)
	}
	if len(miscLinks) != 0 {
		t.Errorf("links touching misc = %d, want 0 (non-enabler, no enabler ancestors)", len(miscLinks))
	}

	_ = rceF
	_ = pivotF

	// Idempotent: a re-run adds nothing, and the specific link sets are unchanged.
	created2, _, err := d.InferAttackPathLinks()
	if err != nil {
		t.Fatal(err)
	}
	if created2 != 0 {
		t.Errorf("re-run created = %d, want 0 (idempotent)", created2)
	}
	credsLinks2, _ := d.FindingLinksTouching(credsF)
	if len(credsLinks2) != 4 {
		t.Errorf("creds links after re-run = %d, want 4 (unchanged)", len(credsLinks2))
	}
}

// TestInferAttackPathLinksPreservesAssertedSource proves the inference never
// downgrades an agent- or operator-asserted link to 'inferred' when the same edge
// would be inferred.
func TestInferAttackPathLinksPreservesAssertedSource(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("infer source test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	credsNode, credsF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "working credential", "valid creds")
	rceNode, rceF := seedChainFinding(t, d, tk.ID, tk.ExplorationID, "RCE", "command injection")
	if err := d.Exploration(tk.ExplorationID).Link(credsNode, RelDerivedFrom, rceNode); err != nil {
		t.Fatal(err)
	}

	// Operator asserts creds→rce (enables) first — the exact edge inference would add.
	if _, err := d.AddFindingLink(credsF, &rceF, nil, FindingLinkEnables, FindingLinkSourceOperator, nil); err != nil {
		t.Fatal(err)
	}

	if _, _, err := d.InferAttackPathLinks(); err != nil {
		t.Fatalf("infer: %v", err)
	}

	links, err := d.FindingLinksTouching(credsF)
	if err != nil {
		t.Fatal(err)
	}
	var found *FindingLink
	for i := range links {
		if links[i].ToFindingID != nil && *links[i].ToFindingID == rceF && links[i].Kind == FindingLinkEnables {
			found = &links[i]
		}
	}
	if found == nil {
		t.Fatal("expected the creds→rce enables link to exist")
	}
	if found.Source != FindingLinkSourceOperator {
		t.Errorf("source = %q, want operator (inference must not downgrade an asserted link)", found.Source)
	}
}
