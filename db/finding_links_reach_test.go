package db

import (
	"fmt"
	"testing"
)

// --- pure unit test (no database) ---

func TestNetworkSegment(t *testing.T) {
	cases := []struct {
		ip, cseg     string
		wantSeg      string // "" = don't assert the exact segment key
		wantInternal bool
		wantOK       bool
	}{
		{"10.74.3.12", "", "10.74.3.0/24", true, true},     // RFC1918 10/8
		{"192.168.1.5", "", "192.168.1.0/24", true, true},  // RFC1918 192.168/16
		{"172.16.9.9", "", "172.16.9.0/24", true, true},    // RFC1918 172.16/12
		{"100.64.2.2", "", "100.64.2.0/24", true, true},    // CGNAT 100.64/10
		{"8.8.8.8", "", "8.8.8.0/24", false, true},         // public
		{"127.0.0.1", "", "127.0.0.0/24", false, true},     // loopback: host-local, not a LAN
		{"169.254.1.1", "", "169.254.1.0/24", false, true}, // link-local: excluded
		{"", "10.74.3.0/24", "10.74.3.0/24", true, true},   // explicit CIDR, internal
		{"", "203.0.113.0/24", "203.0.113.0/24", false, true},
		{"10.9.8.7", "10.74.3.0/24", "10.74.3.0/24", true, true}, // c_segment wins over ip
		{"", "", "", false, false},                               // no network identity
		{"not-an-ip", "", "", false, false},
		{"", "garbage/33", "", false, false},          // bad CIDR, no ip fallback
		{"fd00::1", "", "fd00::/64", true, true},      // IPv6 ULA
		{"2606:4700:4700::1111", "", "", false, true}, // IPv6 public (seg key not asserted)
	}
	for _, c := range cases {
		seg, internal, ok := networkSegment(c.ip, c.cseg)
		if ok != c.wantOK || internal != c.wantInternal {
			t.Errorf("networkSegment(%q,%q) = (seg=%q internal=%v ok=%v), want internal=%v ok=%v",
				c.ip, c.cseg, seg, internal, ok, c.wantInternal, c.wantOK)
		}
		if c.wantSeg != "" && seg != c.wantSeg {
			t.Errorf("networkSegment(%q,%q) seg = %q, want %q", c.ip, c.cseg, seg, c.wantSeg)
		}
	}
}

// --- DB-backed tests (skip when Postgres is unavailable) ---

// segIP builds a host address inside this task's own internal /24. The /24 is
// derived from the (unique, monotonic) task id, so on the shared test database a
// re-run or a neighbouring test never lands findings in the same segment and
// perturbs the per-segment membership this test asserts on.
func segIP(taskID int64, host int) string {
	return fmt.Sprintf("10.%d.%d.%d", (taskID>>8)&0xff, taskID&0xff, host)
}

// seedIPAsset inserts a minimal ip asset and returns its id.
func seedIPAsset(t *testing.T, d *DB, ip string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip) VALUES ('ip', $1) RETURNING id`, ip).Scan(&id); err != nil {
		t.Fatalf("seed asset %s: %v", ip, err)
	}
	return id
}

// seedAssetFinding adds a standalone finding (no exploration node) on one asset,
// so the lateral pass — which keys off assets, not the exploration DAG — is what
// links it.
func seedAssetFinding(t *testing.T, d *DB, taskID int64, vulnclass, name string, assetID int64) int64 {
	t.Helper()
	fid, err := d.AddFinding(taskID, 0, vulnclass, name, "high", "summary", "poc", "worker", []int64{assetID})
	if err != nil {
		t.Fatalf("seed finding %q: %v", name, err)
	}
	return fid
}

func TestInferLateralLinks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("lateral test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	// One internal /24 with two enablers (rce, pivot) and two non-enablers
	// (xss, misconfig), each on its own host — a flat LAN segment, no shared
	// exploration lineage, so the DAG pass would link none of them.
	rceF := seedAssetFinding(t, d, tk.ID, "RCE", "command injection", seedIPAsset(t, d, segIP(tk.ID, 10)))
	pivotF := seedAssetFinding(t, d, tk.ID, "lateral movement", "pivot host", seedIPAsset(t, d, segIP(tk.ID, 20)))
	xssF := seedAssetFinding(t, d, tk.ID, "XSS", "reflected xss", seedIPAsset(t, d, segIP(tk.ID, 30)))
	miscF := seedAssetFinding(t, d, tk.ID, "CORS misconfiguration", "cors", seedIPAsset(t, d, segIP(tk.ID, 40)))

	// A public segment with the same shape: the pass must ignore it wholesale.
	extRceF := seedAssetFinding(t, d, tk.ID, "RCE", "command injection", seedIPAsset(t, d, "203.0.113.10"))
	extXssF := seedAssetFinding(t, d, tk.ID, "XSS", "reflected xss", seedIPAsset(t, d, "203.0.113.20"))

	created, scanned, err := d.InferLateralLinks()
	if err != nil {
		t.Fatalf("infer lateral: %v", err)
	}
	// Four new internal findings, four new links (each enabler → each of the two
	// non-enablers). Loose lower bounds absorb residue on the shared test DB; the
	// per-finding assertions below are exact because they key off fresh ids.
	if scanned < 4 {
		t.Errorf("scanned = %d, want >= 4", scanned)
	}
	if created < 4 {
		t.Errorf("created = %d, want >= 4", created)
	}

	// The rce enabler links OUT to the two non-enablers on its segment (not to the
	// pivot — enabler→enabler is excluded), as inferred 'enables' at conf 0.3.
	rceLinks, err := d.FindingLinksTouching(rceF)
	if err != nil {
		t.Fatal(err)
	}
	if len(rceLinks) != 2 {
		t.Fatalf("links touching rce = %d, want 2 (→xss, →misc; never →pivot)", len(rceLinks))
	}
	for _, l := range rceLinks {
		if l.FromFindingID != rceF {
			t.Errorf("rce link not outbound: from=%d", l.FromFindingID)
		}
		if l.ToFindingID == nil || (*l.ToFindingID != xssF && *l.ToFindingID != miscF) {
			t.Errorf("rce links to unexpected target %v", l.ToFindingID)
		}
		if l.Kind != FindingLinkEnables {
			t.Errorf("rce link kind = %q, want enables", l.Kind)
		}
		if l.Source != FindingLinkSourceInferred {
			t.Errorf("rce link source = %q, want inferred", l.Source)
		}
		if l.Confidence == nil || *l.Confidence != lateralLinkConfidence {
			t.Errorf("rce link confidence = %v, want %v", l.Confidence, lateralLinkConfidence)
		}
	}

	// The pivot enabler links to the same two non-enablers, but as 'pivots_to'.
	pivotLinks, err := d.FindingLinksTouching(pivotF)
	if err != nil {
		t.Fatal(err)
	}
	if len(pivotLinks) != 2 {
		t.Fatalf("links touching pivot = %d, want 2", len(pivotLinks))
	}
	if got := countKind(pivotLinks, FindingLinkPivotsTo); got != 2 {
		t.Errorf("pivot pivots_to links = %d, want 2 (pivot kind carried through)", got)
	}

	// xss is a non-enabler reached by both enablers: exactly two inbound edges, one
	// 'enables' (rce) and one 'pivots_to' (pivot).
	xssLinks, err := d.FindingLinksTouching(xssF)
	if err != nil {
		t.Fatal(err)
	}
	if len(xssLinks) != 2 {
		t.Fatalf("links touching xss = %d, want 2 (one per enabler on the segment)", len(xssLinks))
	}
	for _, l := range xssLinks {
		if l.ToFindingID == nil || *l.ToFindingID != xssF {
			t.Errorf("xss link not inbound to xss: to=%v", l.ToFindingID)
		}
	}
	if countKind(xssLinks, FindingLinkEnables) != 1 || countKind(xssLinks, FindingLinkPivotsTo) != 1 {
		t.Errorf("xss inbound kinds = %+v, want one enables + one pivots_to", xssLinks)
	}

	// The public segment is skipped entirely: neither its enabler nor its victim
	// gains a link.
	if extLinks, _ := d.FindingLinksTouching(extRceF); len(extLinks) != 0 {
		t.Errorf("external rce links = %d, want 0 (public segment not chained)", len(extLinks))
	}
	if extLinks, _ := d.FindingLinksTouching(extXssF); len(extLinks) != 0 {
		t.Errorf("external xss links = %d, want 0", len(extLinks))
	}

	// Idempotent: a re-run adds nothing and leaves the link sets unchanged.
	created2, _, err := d.InferLateralLinks()
	if err != nil {
		t.Fatal(err)
	}
	if created2 != 0 {
		t.Errorf("re-run created = %d, want 0 (idempotent)", created2)
	}
	if again, _ := d.FindingLinksTouching(xssF); len(again) != 2 {
		t.Errorf("xss links after re-run = %d, want 2 (unchanged)", len(again))
	}
}

// TestInferLateralLinksPreservesAssertedSource proves the lateral pass never
// downgrades an agent- or operator-asserted link to 'inferred' when it would infer
// the same segment edge.
func TestInferLateralLinksPreservesAssertedSource(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("lateral source test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	rceF := seedAssetFinding(t, d, tk.ID, "RCE", "command injection", seedIPAsset(t, d, segIP(tk.ID, 10)))
	xssF := seedAssetFinding(t, d, tk.ID, "XSS", "reflected xss", seedIPAsset(t, d, segIP(tk.ID, 30)))

	// Operator asserts rce→xss (enables) first — the exact edge the pass would infer.
	if _, err := d.AddFindingLink(rceF, &xssF, nil, FindingLinkEnables, FindingLinkSourceOperator, nil); err != nil {
		t.Fatal(err)
	}

	if _, _, err := d.InferLateralLinks(); err != nil {
		t.Fatalf("infer lateral: %v", err)
	}

	links, err := d.FindingLinksTouching(rceF)
	if err != nil {
		t.Fatal(err)
	}
	var found *FindingLink
	for i := range links {
		if links[i].ToFindingID != nil && *links[i].ToFindingID == xssF && links[i].Kind == FindingLinkEnables {
			found = &links[i]
		}
	}
	if found == nil {
		t.Fatal("expected the rce→xss enables link to exist")
	}
	if found.Source != FindingLinkSourceOperator {
		t.Errorf("source = %q, want operator (lateral inference must not downgrade an asserted link)", found.Source)
	}
}
