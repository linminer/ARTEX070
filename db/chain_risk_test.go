package db

import "testing"

// --- pure unit test (no database) ---

func TestChainSeverityRankAndCanonical(t *testing.T) {
	ranks := []struct {
		sev  string
		rank int
	}{
		{"critical", 0}, {"Critical", 0}, {" HIGH ", 1}, {"medium", 2}, {"low", 3},
		{"", 4}, {"info", 4}, {"unknown", 4},
	}
	for _, c := range ranks {
		if got := chainSeverityRank(c.sev); got != c.rank {
			t.Errorf("chainSeverityRank(%q) = %d, want %d", c.sev, got, c.rank)
		}
	}
	if got := canonicalSeverity(0, "x"); got != "critical" {
		t.Errorf("canonicalSeverity(0) = %q, want critical", got)
	}
	if got := canonicalSeverity(4, "low"); got != "low" {
		t.Errorf("canonicalSeverity(4, low) = %q, want fallback low", got)
	}
}

// --- DB-backed tests (skip when Postgres is unavailable) ---

// dropRemediation strips the remediation section from findings so they leave the
// shared worklist (the generated remediation column recomputes to NULL). It keeps a
// count/order-sensitive neighbour like TestRemediationWorklist green on the shared
// package database, reliably — unlike a hard delete, which a finding FK can block.
func dropRemediation(t *testing.T, d *DB, ids ...int64) {
	t.Helper()
	for _, id := range ids {
		if _, err := d.Exec(`UPDATE findings SET report='' WHERE id=$1`, id); err != nil {
			t.Logf("cleanup: clear report on finding %d: %v", id, err)
		}
	}
}

func TestChainRiskFor(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("chain risk test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	newF := func(severity, name string) int64 {
		fid, err := d.AddFinding(tk.ID, 0, "vuln", name, severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return fid
	}
	crit := newF("critical", "crit")
	high := newF("high", "high")   // high ─▶ crit
	low := newF("low", "low")      // low ─▶ high ─▶ crit
	creds := newF("medium", "crd") // medium ─▶ crit
	iso := newF("low", "iso")      // isolated
	cx := newF("medium", "cx")     // cx ⇄ cy (cycle)
	cy := newF("high", "cy")
	// No cleanup needed: these findings carry no remediation, so they never enter the
	// worklist, and their links reference only each other.

	link := func(from, to int64) {
		if _, err := d.AddFindingLink(from, &to, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
			t.Fatalf("link %d->%d: %v", from, to, err)
		}
	}
	link(high, crit)
	link(low, high)
	link(creds, crit)
	link(cx, cy)
	link(cy, cx)

	risk, err := d.ChainRiskFor([]int64{crit, high, low, creds, iso, cx, cy})
	if err != nil {
		t.Fatal(err)
	}

	want := map[int64]ChainRisk{
		crit:  {"critical", 0}, // leads nowhere: own severity, no downstream
		high:  {"critical", 1}, // reaches crit
		low:   {"critical", 2}, // reaches high + crit
		creds: {"critical", 1}, // a medium that unlocks a critical — the uplift case
		iso:   {"low", 0},      // isolated: unchanged
		cx:    {"high", 1},     // cycle-safe: reaches cy (high), does not loop
		cy:    {"high", 1},     // reaches cx (medium); own high stays
	}
	for id, w := range want {
		got := risk[id]
		if got.EffectiveSeverity != w.EffectiveSeverity || got.DownstreamCount != w.DownstreamCount {
			t.Errorf("ChainRiskFor[%d] = {%q, %d}, want {%q, %d}",
				id, got.EffectiveSeverity, got.DownstreamCount, w.EffectiveSeverity, w.DownstreamCount)
		}
	}

	// Empty input reads nothing.
	if m, err := d.ChainRiskFor(nil); err != nil || len(m) != 0 {
		t.Errorf("ChainRiskFor(nil) = (%v, %v), want (empty, nil)", m, err)
	}
}

// TestRemediationWorklistChainUplift proves the worklist raises a non-critical
// finding's effective severity to what it chains into, and re-orders on it: a
// medium that enables a critical outranks a plain medium.
func TestRemediationWorklistChainUplift(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("uplift test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	const rem = "## Remediation\n\nfix it\n"
	crit := seedRemFinding(t, d, tk.ID, tk.ExplorationID, "RCE", "crit rce", "critical", rem)
	medEnabler := seedRemFinding(t, d, tk.ID, tk.ExplorationID, "working credential", "leaked creds", "medium", rem)
	plainMed := seedRemFinding(t, d, tk.ID, tk.ExplorationID, "CORS misconfiguration", "cors", "medium", rem)
	// Un-pollute via defer (not t.Cleanup): t.Cleanup runs after the test's
	// `defer d.Close()`, so it would hit a closed DB; this defer, registered after
	// that one, runs first (LIFO) while the connection is still open.
	defer dropRemediation(t, d, crit, medEnabler, plainMed)

	// The medium credentials finding unlocks the critical RCE.
	if _, err := d.AddFindingLink(medEnabler, &crit, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}

	items, err := d.RemediationWorklist()
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[int64]*RemediationItem, len(items))
	for _, it := range items {
		byID[it.ID] = it
	}

	if it := byID[medEnabler]; it == nil || it.ChainSeverity != "critical" || it.ChainCount != 1 {
		t.Errorf("medEnabler chain risk = %+v, want chain_severity=critical chain_count=1", it)
	}
	if it := byID[plainMed]; it == nil || it.ChainSeverity != "medium" || it.ChainCount != 0 {
		t.Errorf("plainMed chain risk = %+v, want chain_severity=medium chain_count=0", it)
	}
	if it := byID[crit]; it == nil || it.ChainSeverity != "critical" {
		t.Errorf("crit chain_severity = %v, want critical", it)
	}

	// Order: crit first (critical/critical), then the uplifted medium (critical via
	// chain), then the plain medium — the uplift lifts medEnabler above plainMed.
	pos := func(id int64) int {
		for i, it := range items {
			if it.ID == id {
				return i
			}
		}
		return -1
	}
	if !(pos(crit) < pos(medEnabler) && pos(medEnabler) < pos(plainMed)) {
		t.Errorf("chain-uplift order wrong: crit=%d medEnabler=%d plainMed=%d (want ascending)",
			pos(crit), pos(medEnabler), pos(plainMed))
	}
}

func TestChainRiskExcludesFixedDownstream(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("chain risk exclude fixed", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(severity, name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, "vuln", name, severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}
	// low finding enables a critical one; once the critical is fixed, the low must no
	// longer be uplifted or counted.
	low := mk("low", "low enabler chainfixed")
	crit := mk("critical", "critical downstream chainfixed")
	if _, err := d.AddFindingLink(low, &crit, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(crit, FindingFixed); err != nil {
		t.Fatal(err)
	}

	risk, err := d.ChainRiskFor([]int64{low})
	if err != nil {
		t.Fatal(err)
	}
	got := risk[low]
	if got.EffectiveSeverity != "low" {
		t.Errorf("EffectiveSeverity = %q, want low (fixed downstream must not uplift)", got.EffectiveSeverity)
	}
	if got.DownstreamCount != 0 {
		t.Errorf("DownstreamCount = %d, want 0 (fixed downstream must not count)", got.DownstreamCount)
	}
}

// TestChainRiskExcludedTarget is the mirror of TestChainRiskExcludesFixedDownstream:
// there the DOWNSTREAM is fixed, here the TARGET itself is. An excluded target is no
// longer a live attack step, so it reports its own severity with no uplift and an
// empty downstream — the graph is not walked from it.
func TestChainRiskExcludedTarget(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("chain risk excluded target", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	mk := func(severity, name string) int64 {
		id, err := d.AddFinding(tk.ID, 0, "vuln", name, severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("add finding %q: %v", name, err)
		}
		return id
	}
	// A medium target that enables a critical: while live it is uplifted to critical
	// with a downstream of 1 (the uplift case).
	med := mk("medium", "mid enabler excludedtarget")
	crit := mk("critical", "critical downstream excludedtarget")
	if _, err := d.AddFindingLink(med, &crit, nil, FindingLinkEnables, FindingLinkSourceInferred, nil); err != nil {
		t.Fatal(err)
	}

	// Baseline: the live target carries the uplift.
	if risk, err := d.ChainRiskFor([]int64{med}); err != nil {
		t.Fatal(err)
	} else if got := risk[med]; got.EffectiveSeverity != "critical" || got.DownstreamCount != 1 {
		t.Fatalf("live target baseline = {%q,%d}, want {critical,1}", got.EffectiveSeverity, got.DownstreamCount)
	}

	// Fix the target itself: it must now read as its own severity, no uplift.
	if _, err := d.SetFindingStatus(med, FindingFixed); err != nil {
		t.Fatal(err)
	}
	risk, err := d.ChainRiskFor([]int64{med})
	if err != nil {
		t.Fatal(err)
	}
	got := risk[med]
	if got.EffectiveSeverity != "medium" {
		t.Errorf("EffectiveSeverity = %q, want medium (an excluded target gets no uplift)", got.EffectiveSeverity)
	}
	if got.DownstreamCount != 0 {
		t.Errorf("DownstreamCount = %d, want 0 (an excluded target has no downstream)", got.DownstreamCount)
	}
}
