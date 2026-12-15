package db

import (
	"context"
	"testing"
	"time"
)

// A tracked batch rolls up its members' retest states into Done/Total, each
// member anchored to its own retest; finishing a member's retest advances the
// progress, an empty member list is a no-op, and delete removes the batch.
// Scoped to this test's own findings, so shared-DB residue cannot affect it.
func TestRetestBatchProgressAndDelete(t *testing.T) {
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
		t.Cleanup(func() { _, _ = d.DeleteFinding(id) }) // cascades to retest + batch members
		return id
	}
	f1, f2 := mk("batch-a"), mk("batch-b")
	fin := time.Now().UTC().Add(-time.Minute)
	r1 := insertRetestRow(t, d, f1, "running", "", nil)         // not done
	r2 := insertRetestRow(t, d, f2, "completed", "fixed", &fin) // done

	id, err := d.CreateRetestBatch(ctx, "re-check the two", []RetestBatchMemberInput{
		{FindingID: f1, RetestID: r1}, {FindingID: f2, RetestID: r2},
	})
	if err != nil {
		t.Fatalf("CreateRetestBatch: %v", err)
	}
	if id == 0 {
		t.Fatal("CreateRetestBatch returned id 0 for a non-empty batch")
	}
	t.Cleanup(func() { _ = d.DeleteRetestBatch(ctx, id) })

	find := func() *RetestBatch {
		batches, err := d.ListRetestBatches(ctx)
		if err != nil {
			t.Fatalf("ListRetestBatches: %v", err)
		}
		for i := range batches {
			if batches[i].ID == id {
				return &batches[i]
			}
		}
		return nil
	}

	b := find()
	if b == nil {
		t.Fatal("batch not listed")
	}
	if b.Total != 2 || b.Done != 1 {
		t.Fatalf("progress = %d/%d, want 1/2", b.Done, b.Total)
	}
	if len(b.Members) != 2 {
		t.Fatalf("members = %d, want 2", len(b.Members))
	}
	for _, m := range b.Members {
		if wantDone := m.FindingID == f2; m.Done != wantDone {
			t.Fatalf("member %d done=%v, want %v", m.FindingID, m.Done, wantDone)
		}
	}

	// Finishing the running retest completes the batch.
	if _, err := d.Exec(`UPDATE finding_retests SET status='completed', verdict='reproduced' WHERE id=$1`, r1); err != nil {
		t.Fatal(err)
	}
	if b = find(); b.Done != 2 || b.Total != 2 {
		t.Fatalf("after finishing, progress = %d/%d, want 2/2", b.Done, b.Total)
	}

	// An empty member list records nothing.
	if zero, err := d.CreateRetestBatch(ctx, "nothing", nil); err != nil || zero != 0 {
		t.Fatalf("empty batch = (%d, %v), want (0, nil)", zero, err)
	}

	// Delete removes it from the list (findings/retests untouched).
	if err := d.DeleteRetestBatch(ctx, id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if find() != nil {
		t.Fatal("batch still listed after delete")
	}
}
