package db

import (
	"context"
	"testing"
	"time"
)

// insertRetestRow inserts a finding_retests row directly with a chosen status,
// verdict and finished_at, bypassing the higher-level retest-creation flow so a
// test can set terminal states precisely. snapshot is NOT NULL, so pass '{}'.
func insertRetestRow(t *testing.T, d *DB, findingID int64, status, verdict string, finished *time.Time) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO finding_retests (finding_id, status, verdict, snapshot, finished_at)
		VALUES ($1,$2,$3,'{}'::jsonb,$4) RETURNING id`, findingID, status, verdict, finished).Scan(&id); err != nil {
		t.Fatalf("insert retest (%s/%s): %v", status, verdict, err)
	}
	return id
}

// TestRetestQueueOrdering verifies the default "queue" sort surfaces work in
// flight first: running (retesting now), then pending (queued), then the rest.
// Assertions are relative to this test's own findings, so residue in the shared
// test DB (interleaved between these rows) does not affect the result.
func TestRetestQueueOrdering(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	ctx := context.Background()

	mk := func(name string) int64 {
		id, err := d.AddFinding(0, 0, "vc", name, "high", "s", "e", "w", nil)
		if err != nil {
			t.Fatalf("AddFinding: %v", err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFinding(id) }) // cascades to finding_retests
		return id
	}

	fDone := mk("done")
	fPend := mk("pending")
	fRun := mk("running")

	fin := time.Now().UTC().Add(-time.Hour)
	insertRetestRow(t, d, fDone, "completed", "reproduced", &fin)
	insertRetestRow(t, d, fPend, "pending", "", nil)
	insertRetestRow(t, d, fRun, "running", "", nil)

	mine := map[int64]bool{fDone: true, fPend: true, fRun: true}

	items, _, err := d.ListFindingRetestsPage(ctx, RetestScopeAll, RetestSortQueue, false, nil, false, 1, 1000)
	if err != nil {
		t.Fatalf("ListFindingRetestsPage: %v", err)
	}
	var order []int64
	for _, it := range items {
		if mine[it.FindingID] {
			order = append(order, it.FindingID)
		}
	}
	want := []int64{fRun, fPend, fDone} // running, then queued, then the rest
	if len(order) != len(want) {
		t.Fatalf("got %d of this test's retests, want %d (order=%v)", len(order), len(want), order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("queue order = %v, want %v (running, pending, done)", order, want)
		}
	}
}

// TestFindingLastRetestColumns verifies the findings list surfaces the most recent
// completed retest's time and verdict. Scoped to one finding via GetFinding, so it
// is fully isolated from other rows.
func TestFindingLastRetestColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}

	id, err := d.AddFinding(0, 0, "vc", "name", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFinding(id) })

	// No retest yet: no last-retest info.
	f, err := d.GetFinding(id)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v (nil=%v)", err, f == nil)
	}
	if f.LastRetestAt != nil || f.LastRetestVerdict != "" {
		t.Fatalf("before retest: LastRetestAt=%v verdict=%q, want nil/empty", f.LastRetestAt, f.LastRetestVerdict)
	}

	// A pending retest (no verdict, not finished) must NOT count as a last retest.
	insertRetestRow(t, d, id, "pending", "", nil)
	// An older completed retest.
	old := time.Now().UTC().Add(-48 * time.Hour)
	insertRetestRow(t, d, id, "completed", "reproduced", &old)
	// A newer completed retest — this is the one that should surface.
	recent := time.Now().UTC().Add(-2 * time.Hour)
	insertRetestRow(t, d, id, "completed", "fixed", &recent)

	f, err = d.GetFinding(id)
	if err != nil || f == nil {
		t.Fatalf("GetFinding after retests: %v", err)
	}
	if f.LastRetestVerdict != "fixed" {
		t.Errorf("LastRetestVerdict = %q, want fixed (most recent completed)", f.LastRetestVerdict)
	}
	if f.LastRetestAt == nil {
		t.Fatalf("LastRetestAt = nil, want ~%v", recent)
	}
	if diff := f.LastRetestAt.Sub(recent); diff < -time.Second || diff > time.Second {
		t.Errorf("LastRetestAt = %v, want ~%v", f.LastRetestAt, recent)
	}
}
