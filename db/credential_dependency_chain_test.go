package db

import (
	"context"
	"testing"
)

// The "up" resolver (Phase C): CredentialDependencyChain walks upstream over credential
// edges (typed + the working-credentials heuristic), transitively and nearest-first,
// carrying each source's current state (status, machine verification, latest sealed
// retest verdict) so a retest can condition on it.
func TestCredentialDependencyChain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()

	tk, err := d.CreateTask("cred chain", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(vulnclass, name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, vulnclass, name, "high", "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}

	// Chain: root --(working-creds heuristic)--> mid --(typed credential edge)--> leaf
	root := mk("working credential", "leaked signing key")
	mid := mk("broken access control", "forge admin jwt")
	leaf := mk("idor", "read other tenants via admin jwt")

	if _, err := d.AddFindingLink(root, &mid, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	midLeafLink, err := d.AddFindingLink(mid, &leaf, nil, FindingLinkEnables, FindingLinkSourceInferredLLM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertLinkCredential(midLeafLink, "jwt:rs256:kid=prod", "leaf reuses the jwt mid forges"); err != nil {
		t.Fatal(err)
	}

	// Seal a retest verdict on the root so chain state surfaces it.
	r, conv, _, err := d.CreateFindingRetest(ctx, root, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, conv.ID, "reproduced", "root still live", "the signing key is still exposed"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}

	chain, err := d.CredentialDependencyChain(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 {
		t.Fatalf("chain(leaf) = %d nodes (%+v), want 2 (mid depth1, root depth2)", len(chain), chain)
	}
	// Nearest-first: mid at depth 1 (typed, class known), root at depth 2 (heuristic).
	if chain[0].FindingID != mid || chain[0].Depth != 1 || !chain[0].Typed ||
		chain[0].CredentialClass != "jwt:rs256:kid=prod" {
		t.Errorf("chain[0] = %+v, want mid depth1 typed jwt:rs256:kid=prod", chain[0])
	}
	if chain[1].FindingID != root || chain[1].Depth != 2 || chain[1].Typed {
		t.Errorf("chain[1] = %+v, want root depth2 heuristic", chain[1])
	}
	// The root carries its current state from the sealed retest.
	if chain[1].LatestVerdict != "reproduced" || chain[1].VerificationStatus != "verified" {
		t.Errorf("root state = verdict %q verification %q, want reproduced/verified",
			chain[1].LatestVerdict, chain[1].VerificationStatus)
	}
	if chain[1].Name != "leaked signing key" || chain[1].Status != "pending" {
		t.Errorf("root node = name %q status %q, want name/pending", chain[1].Name, chain[1].Status)
	}

	// A finding with no credential source has an empty chain.
	if c, err := d.CredentialDependencyChain(root); err != nil || len(c) != 0 {
		t.Errorf("chain(root) = (%+v, %v), want empty", c, err)
	}
}

// A cyclic edge set terminates (visited-set + depth cap), never loops forever.
func TestCredentialDependencyChainCycleSafe(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("cred cycle", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	mk := func(name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, "working credential", name, "high", "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding: %v", err)
		}
		return id
	}
	a, b := mk("cred a"), mk("cred b")
	if _, err := d.AddFindingLink(a, &b, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFindingLink(b, &a, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	// a's source is b; b's source is a (already visited), so the walk stops at {b}.
	chain, err := d.CredentialDependencyChain(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 1 || chain[0].FindingID != b {
		t.Fatalf("cyclic chain(a) = %+v, want exactly [b]", chain)
	}
}

// The "down" resolver: CredentialDependentsOf returns the immediate findings that depend
// on a finding's credential — typed outgoing edges (class known), plus the deterministic
// outgoing enabler edges only when the finding is itself a working_credentials source.
func TestCredentialDependentsOf(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("cred dependents", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	mk := func(vulnclass, name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, vulnclass, name, "high", "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}

	// A working-credentials source with a typed dependent and a heuristic dependent.
	src := mk("working credential", "leaked signing key")
	typedDep := mk("broken access control", "forge admin jwt")
	heurDep := mk("idor", "reuse creds for tenant read")

	typedLink, err := d.AddFindingLink(src, &typedDep, nil, FindingLinkEnables, FindingLinkSourceInferredLLM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertLinkCredential(typedLink, "jwt:rs256", "dep forges a jwt from src"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFindingLink(src, &heurDep, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}

	deps, err := d.CredentialDependentsOf(src)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]CredentialDependent{}
	for _, dep := range deps {
		got[dep.DependentFindingID] = dep
	}
	if len(got) != 2 {
		t.Fatalf("dependents of src = %d (%+v), want 2 (typed + heuristic)", len(deps), deps)
	}
	if td := got[typedDep]; !td.Typed || td.CredentialClass != "jwt:rs256" {
		t.Errorf("typed dependent = %+v, want typed jwt:rs256", td)
	}
	if hd := got[heurDep]; hd.Typed || hd.Name != "reuse creds for tenant read" {
		t.Errorf("heuristic dependent = %+v, want untyped with name", hd)
	}

	// A NON-working-credentials finding yields only its typed outgoing edges, never the
	// deterministic heuristic ones (it does not produce a credential).
	plain := mk("information disclosure", "verbose error")
	if _, err := d.AddFindingLink(plain, &heurDep, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	if pd, err := d.CredentialDependentsOf(plain); err != nil || len(pd) != 0 {
		t.Errorf("dependents of non-credential finding = (%+v, %v), want none", pd, err)
	}
}
