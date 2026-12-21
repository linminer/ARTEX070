package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// The synthesis system prompt must keep its discipline (one shared defect, a single
// remediation that closes the whole family, evidence-grounded, no invention), and the
// builder must render the cluster digest with its members.
func TestBuildClusterSynthesisPromptMarkers(t *testing.T) {
	for _, m := range clusterSynthPromptMarkers {
		if !strings.Contains(clusterSynthSystemPrompt, m) {
			t.Errorf("synthesis prompt dropped marker %q", m)
		}
	}
	c := FindingCluster{Title: "forgeable signing", RootCause: "HMAC key is public"}
	members := []ClusterSynthMember{
		{FindingID: 12, RefCode: "ARTEX-F-000012", Severity: "high", VulnClass: "auth", Name: "forge token", Summary: "signed with the public key", Evidence: "accepted a self-signed token"},
	}
	system, user := BuildClusterSynthesisPrompt(c, members)
	if system != clusterSynthSystemPrompt {
		t.Error("BuildClusterSynthesisPrompt must return the synthesis system prompt unchanged")
	}
	for _, want := range []string{"forgeable signing", "HMAC key is public", "ARTEX-F-000012", "accepted a self-signed token"} {
		if !strings.Contains(user, want) {
			t.Errorf("rendered prompt missing %q", want)
		}
	}
}

// ParseClusterSynthesis reads a bare object and one embedded in prose; an empty/objectless
// reply is an error (synthesis must produce something). Report() appends the remediation
// as its own section.
func TestParseClusterSynthesisAndReport(t *testing.T) {
	obj := `{"synthesized_report":"One public key signs every token.","severity":"critical","remediation":"Rotate to a server-only key and verify server-side.","blast_radius":{"findings":4,"endpoints":9}}`
	got, err := ParseClusterSynthesis(obj)
	if err != nil {
		t.Fatal(err)
	}
	if got.Severity != "critical" || !strings.Contains(got.SynthesizedReport, "public key") {
		t.Fatalf("bad parse: %+v", got)
	}
	report := got.Report()
	if !strings.Contains(report, "One public key signs every token.") || !strings.Contains(report, "**Remediation:** Rotate to a server-only key") {
		t.Errorf("Report() did not compose narrative + remediation: %q", report)
	}

	prose := "Here is the synthesis:\n```json\n" + obj + "\n```\nDone."
	if _, err := ParseClusterSynthesis(prose); err != nil {
		t.Errorf("prose-embedded object should parse: %v", err)
	}
	for _, bad := range []string{"", "   ", "no json here"} {
		if _, err := ParseClusterSynthesis(bad); err == nil {
			t.Errorf("objectless reply %q should error", bad)
		}
	}
}

// The vet + synthesis storage lifecycle: confirm a cluster, read it back, store a
// synthesized report (severity refined, blast radius kept), see it only in the
// confirmed-cluster export reader, and prove dismiss frees its members.
func TestClusterVetAndSynthesisLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	mkF, _ := seedEdgeTask(t, d, "cluster synth")
	a := mkF("auth", "forge a", "high")
	b := mkF("auth", "forge b", "critical")
	for _, id := range []int64{a, b} {
		if err := d.SetFindingVerification(id, VerificationVerified, 3, ""); err != nil {
			t.Fatal(err)
		}
	}
	const title = "forgeable-tokens-synth-test"
	created, _, err := d.SaveClusters(0, []ClusterProposal{{
		Title: title, RootCause: "public signing key", Severity: "high",
		MemberFindingIDs: []int64{a, b}, Model: "m",
	}})
	if err != nil || created != 1 {
		t.Fatalf("SaveClusters: created=%d err=%v", created, err)
	}
	// Locate this test's cluster by its unique title (the DB is shared across tests, so
	// instance-wide clusters from siblings are also present).
	clusters, err := d.ClustersForCompany(0, false)
	if err != nil {
		t.Fatal(err)
	}
	var cid int64
	for _, c := range clusters {
		if c.Title == title {
			cid = c.ID
		}
	}
	if cid == 0 {
		t.Fatalf("saved cluster %q not found among %d clusters", title, len(clusters))
	}

	// A proposed cluster is NOT in the export reader (confirmed-only).
	if cs, _, err := d.ClustersForFindings([]int64{a, b}); err != nil || len(cs) != 0 {
		t.Fatalf("proposed cluster must not appear in export: got %d (err %v)", len(cs), err)
	}

	// Confirm, then it appears with its in-scope members.
	if err := d.SetClusterStatus(cid, ClusterConfirmed); err != nil {
		t.Fatal(err)
	}
	cs, members, err := d.ClustersForFindings([]int64{a, b})
	if err != nil || len(cs) != 1 {
		t.Fatalf("confirmed cluster should appear: got %d (err %v)", len(cs), err)
	}
	if len(members[cid]) != 2 {
		t.Errorf("want 2 in-scope members, got %d", len(members[cid]))
	}
	// Scoping members to the export set: with only one finding in scope, one member shows.
	if _, m1, _ := d.ClustersForFindings([]int64{a}); len(m1[cid]) != 1 {
		t.Errorf("member list must be restricted to the exported findings; got %d", len(m1[cid]))
	}

	// Synthesis storage: narrative + refined severity + blast radius.
	blast := json.RawMessage(`{"findings":2,"endpoints":5}`)
	if err := d.SetClusterSynthesis(cid, "The one defect.", "critical", blast); err != nil {
		t.Fatal(err)
	}
	got, err := d.ClusterByID(cid)
	if err != nil {
		t.Fatal(err)
	}
	if got.SynthesizedReport != "The one defect." || got.Severity != "critical" {
		t.Errorf("synthesis not stored: report=%q sev=%q", got.SynthesizedReport, got.Severity)
	}
	if string(got.BlastRadius) == "" {
		t.Error("blast radius not stored")
	}
	if mem, err := d.ClusterMembersForSynthesis(cid); err != nil || len(mem) != 2 {
		t.Fatalf("ClusterMembersForSynthesis: got %d (err %v)", len(mem), err)
	}
	// ClusterForFinding resolves a member's active cluster (drives the finding badge).
	if fc, fm, ok, err := d.ClusterForFinding(a); err != nil || !ok || fc.ID != cid || len(fm) != 2 {
		t.Fatalf("ClusterForFinding(a): ok=%v id=%d members=%d err=%v", ok, fc.ID, len(fm), err)
	}

	// Dismiss frees the members (membership rows deleted) and drops it from the export.
	if err := d.SetClusterStatus(cid, ClusterDismissed); err != nil {
		t.Fatal(err)
	}
	if mem, _ := d.ClusterMembers(cid); len(mem) != 0 {
		t.Errorf("dismiss must free members, still has %d", len(mem))
	}
	if cs, _, _ := d.ClustersForFindings([]int64{a, b}); len(cs) != 0 {
		t.Errorf("dismissed cluster must not appear in export, got %d", len(cs))
	}
	// A dismissed cluster is no longer the finding's active cluster.
	if _, _, ok, err := d.ClusterForFinding(a); err != nil || ok {
		t.Errorf("ClusterForFinding must be empty after dismiss: ok=%v err=%v", ok, err)
	}
	// Freed findings can be re-clustered.
	if free, err := d.freeClusterMembers([]int64{a, b}); err != nil || len(free) != 2 {
		t.Fatalf("members not freed after dismiss: free=%d err=%v", len(free), err)
	}
}
