package db

import (
	"context"
	"testing"
)

// TestDedupeFindings verifies the cross-task dedup pass: active findings that
// share a normalized vulnclass + identical asset set collapse onto the earliest
// (canonical) finding, non-matching / non-fingerprintable / already-dispositioned
// findings are untouched, and a second run is a no-op.
func TestDedupeFindings(t *testing.T) {
	// Isolated scratch DB: DedupeFindings is a global pass and this test asserts a
	// global Scanned count, which any fingerprintable finding left behind by
	// another test in the shared DB would inflate (want 3, got 4).
	_, d := openScratch(t, "dedup")

	ctx := context.Background()

	taskA, err := d.CreateTask("dedup task A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskA.ID)
	taskB, err := d.CreateTask("dedup task B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskB.ID)

	add := func(task *Task, vulnclass string, assets []int64) int64 {
		es := d.Exploration(task.ExplorationID)
		nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": vulnclass, "severity": "high"}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		fid, err := d.AddFinding(task.ID, nodeID, vulnclass, vulnclass, "high", "summary", "poc", "worker", assets)
		if err != nil {
			t.Fatal(err)
		}
		return fid
	}

	// Canonical + its cross-task duplicate (case/spacing differ but normalize equal,
	// identical asset set). f1 is created first → lowest id → canonical.
	f1 := add(taskA, "SQL Injection", []int64{101})
	f2 := add(taskB, "sql   injection", []int64{101})
	// Same vulnclass, different asset set → not a duplicate.
	f3 := add(taskB, "SQL Injection", []int64{102})
	// No assets → not fingerprintable, never collapsed.
	f4 := add(taskA, "XSS", nil)
	// Empty vulnclass → not fingerprintable.
	f5 := add(taskA, "", []int64{101})
	// Shares f1's fingerprint but already dispositioned (fixed) → excluded from the
	// candidate set, so it is neither canonical nor marked, and stays fixed.
	f6 := add(taskA, "SQL Injection", []int64{101})
	if _, err := d.SetFindingStatus(f6, FindingFixed); err != nil {
		t.Fatal(err)
	}

	res, err := d.DedupeFindings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Fingerprintable candidates examined: f1, f2, f3 (f4 no assets, f5 empty class,
	// f6 not a candidate status).
	if res.Scanned != 3 {
		t.Fatalf("Scanned: want 3, got %d", res.Scanned)
	}
	if res.Groups != 1 {
		t.Fatalf("Groups: want 1, got %d", res.Groups)
	}
	if res.Marked != 1 {
		t.Fatalf("Marked: want 1, got %d", res.Marked)
	}

	// f2 collapsed onto f1.
	got2, err := d.GetFinding(f2)
	if err != nil || got2 == nil {
		t.Fatalf("GetFinding(f2): %v", err)
	}
	if got2.Status != FindingDuplicate {
		t.Fatalf("f2 status: want duplicate, got %q", got2.Status)
	}
	if got2.DuplicateOf == nil || *got2.DuplicateOf != f1 {
		t.Fatalf("f2 duplicate_of: want %d, got %v", f1, got2.DuplicateOf)
	}

	// Canonical and the non-matching / terminal findings are untouched.
	assertStatus := func(id int64, want string) {
		f, err := d.GetFinding(id)
		if err != nil || f == nil {
			t.Fatalf("GetFinding(%d): %v", id, err)
		}
		if f.Status != want {
			t.Fatalf("finding %d status: want %q, got %q", id, want, f.Status)
		}
		if want != FindingDuplicate && f.DuplicateOf != nil {
			t.Fatalf("finding %d duplicate_of: want nil, got %v", id, f.DuplicateOf)
		}
	}
	assertStatus(f1, FindingPending)
	assertStatus(f3, FindingPending)
	assertStatus(f4, FindingPending)
	assertStatus(f5, FindingPending)
	assertStatus(f6, FindingFixed)

	// A status-change event was recorded for f2 (pending → duplicate).
	var evts int
	if err := d.QueryRow(
		`SELECT count(*) FROM finding_status_events WHERE finding_id=$1 AND to_status=$2`,
		f2, FindingDuplicate).Scan(&evts); err != nil {
		t.Fatal(err)
	}
	if evts != 1 {
		t.Fatalf("finding_status_events for f2→duplicate: want 1, got %d", evts)
	}

	// Idempotent: f2 has left the candidate set, so a second run collapses nothing.
	res2, err := d.DedupeFindings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Marked != 0 || res2.Groups != 0 {
		t.Fatalf("second run: want no-op, got marked=%d groups=%d", res2.Marked, res2.Groups)
	}
	if res2.Scanned != 2 {
		t.Fatalf("second run Scanned: want 2 (f1,f3), got %d", res2.Scanned)
	}
}
