package db

import (
	"fmt"
	"testing"
)

// The reasoner types a credential/token-reuse edge; a retest consumes that typing
// from the TARGET end (CredentialDependenciesTargeting). A non-credential chain is
// left untyped, and typing is add-only (first typing of an edge wins).
func TestSaveLLMChainLinksCredentialTyping(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("cred typing", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(vulnclass, name, severity string) int64 {
		id, err := d.AddFinding(tk.ID, 0, vulnclass, name, severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}
	src := mk("working credential", "jwt signing key leak", "high")        // the credential source
	dst := mk("broken access control", "admin via forged jwt", "critical") // reuses the minted token
	other := mk("XSS", "reflected", "low")

	props := []ChainProposal{
		// credential chain: src mints a JWT that dst reuses.
		{FromRef: fmt.Sprint(src), ToRef: fmt.Sprint(dst), Kind: "enables", Confidence: 0.8,
			Rationale:  "dst authenticates with a JWT forged from src's leaked key",
			Dependency: "credential", CredentialClass: "jwt:rs256:kid=prod-1"},
		// non-credential chain: no typing.
		{FromRef: fmt.Sprint(src), ToRef: fmt.Sprint(other), Kind: "enables", Confidence: 0.4,
			Rationale: "foothold"},
	}
	if _, _, err := d.SaveLLMChainLinks(props); err != nil {
		t.Fatal(err)
	}

	// The credential edge is typed and reachable from the TARGET (what retest consumes).
	deps, err := d.CredentialDependenciesTargeting(dst)
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 1 {
		t.Fatalf("CredentialDependenciesTargeting(dst) = %d, want 1", len(deps))
	}
	if deps[0].SourceFindingID != src || deps[0].CredentialClass != "jwt:rs256:kid=prod-1" ||
		deps[0].LinkSource != FindingLinkSourceInferredLLM {
		t.Errorf("dep = %+v, want source=%d class=jwt:rs256:kid=prod-1 inferred_llm", deps[0], src)
	}

	// The non-credential edge is NOT typed.
	if nd, err := d.CredentialDependenciesTargeting(other); err != nil || len(nd) != 0 {
		t.Errorf("non-credential target typing = (%+v, %v), want none", nd, err)
	}

	// CredentialDependencyForLink round-trips.
	if c, err := d.CredentialDependencyForLink(deps[0].LinkID); err != nil || c == nil ||
		c.CredentialClass != "jwt:rs256:kid=prod-1" {
		t.Errorf("CredentialDependencyForLink = (%+v, %v)", c, err)
	}

	// Idempotent + first typing wins: a re-run with a different class keeps the original.
	props[0].CredentialClass = "jwt:hs256"
	if _, _, err := d.SaveLLMChainLinks(props); err != nil {
		t.Fatal(err)
	}
	if again, err := d.CredentialDependenciesTargeting(dst); err != nil || len(again) != 1 ||
		again[0].CredentialClass != "jwt:rs256:kid=prod-1" {
		t.Errorf("after re-run = (%+v, %v), want unchanged original class", again, err)
	}
}

// Typing attaches to an edge a deterministic pass already created without typing, and
// an empty class normalizes to "unknown" (still flags the edge as credential-dependent).
func TestUpsertLinkCredentialTypesExistingEdge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("cred typing existing", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, "x", name, "medium", "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}
	from, to := mk("src"), mk("dst")

	// A deterministic pass created the edge, untyped.
	linkID, err := d.AddFindingLink(from, &to, nil, FindingLinkEnables, FindingLinkSourceInferred, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := d.CredentialDependencyForLink(linkID); err != nil || c != nil {
		t.Fatalf("new edge should be untyped, got (%+v, %v)", c, err)
	}

	// Typing attaches to the existing edge; an empty class becomes "unknown".
	if err := d.UpsertLinkCredential(linkID, "", "marked a credential dep, class unclear"); err != nil {
		t.Fatal(err)
	}
	c, err := d.CredentialDependencyForLink(linkID)
	if err != nil || c == nil || c.CredentialClass != credentialClassUnknown {
		t.Fatalf("typed edge = (%+v, %v), want class=%q", c, err, credentialClassUnknown)
	}
}

// The deterministic fallback (Phase B): an incoming enables edge whose SOURCE finding is
// a working_credentials finding is surfaced as a coarse credential-dependency hint, so
// the Rung 0 retest guard still fires where the LLM typing pass never ran. A
// non-credential source is ignored, the source name falls back to vulnclass when
// unnamed, and an edge already typed is excluded (reported with its class instead).
func TestCredentialDependencyHeuristicsTargeting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("cred heuristic", "goal", nil, 0, 0)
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
	credSrc := mk("working credential", "leaked api token")   // working_credentials category
	credSrcUnnamed := mk("leaked credential", "")             // empty name -> SourceName falls back to vulnclass
	plainSrc := mk("information disclosure", "verbose error") // not a credential category
	target := mk("broken access control", "admin via reused token")

	// Deterministic (inferred) enabler edges into the target.
	credLink, err := d.AddFindingLink(credSrc, &target, nil, FindingLinkEnables, FindingLinkSourceInferred, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFindingLink(credSrcUnnamed, &target, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFindingLink(plainSrc, &target, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}

	heur, err := d.CredentialDependencyHeuristicsTargeting(target)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	for _, h := range heur {
		got[h.SourceFindingID] = h.SourceName
	}
	if len(got) != 2 {
		t.Fatalf("heuristics = %d (%+v), want 2 working-credentials sources", len(heur), heur)
	}
	if _, ok := got[plainSrc]; ok {
		t.Error("non-credential source must not be a heuristic credential dependency")
	}
	if got[credSrc] != "leaked api token" {
		t.Errorf("named source name = %q, want the finding name", got[credSrc])
	}
	if got[credSrcUnnamed] != "leaked credential" {
		t.Errorf("unnamed source name = %q, want vulnclass fallback", got[credSrcUnnamed])
	}

	// Once an edge is typed, it drops out of the heuristic view and into the typed view.
	if err := d.UpsertLinkCredential(credLink, "api-token", "typed by reasoner"); err != nil {
		t.Fatal(err)
	}
	heur2, err := d.CredentialDependencyHeuristicsTargeting(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range heur2 {
		if h.LinkID == credLink {
			t.Error("typed edge should be excluded from the heuristic view")
		}
	}
	if len(heur2) != 1 {
		t.Fatalf("after typing one of two edges, heuristics = %d, want 1", len(heur2))
	}
	if typed, err := d.CredentialDependenciesTargeting(target); err != nil || len(typed) != 1 ||
		typed[0].CredentialClass != "api-token" {
		t.Fatalf("typed view = (%+v, %v), want one api-token dep", typed, err)
	}
}
