package db

import "testing"

// TestPruneLLMRecords checks the age-based llm_records prune: rows older than the
// window are deleted while rows inside it survive, the batch size caps one call,
// and a disabled window (days<1) or empty batch is a no-op. The aged rows are dated
// far in the past so that ORDER BY ts puts them first on this shared/throwaway DB,
// making the batch-cap assertion deterministic. This test prunes globally, so it is
// only safe against a throwaway Postgres (ARTEX_PG_DSN), never the live DB.
func TestPruneLLMRecords(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}

	ins := func(ageDays int) int64 {
		var id int64
		if err := d.QueryRow(
			`INSERT INTO llm_records(model, session_id, status, ts)
			 VALUES ('m','prune-test','ok', now()-make_interval(days => $1)) RETURNING id`,
			ageDays,
		).Scan(&id); err != nil {
			t.Fatalf("insert (age %d): %v", ageDays, err)
		}
		return id
	}
	exists := func(id int64) bool {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM llm_records WHERE id=$1`, id).Scan(&n); err != nil {
			t.Fatalf("exists(%d): %v", id, err)
		}
		return n == 1
	}

	// Two aged rows (~100y back → the global-oldest, so a bounded batch grabs them
	// first) and one recent row inside the window.
	aged1 := ins(36500)
	aged2 := ins(36500)
	recent := ins(0)

	// Disabled window or empty batch: strict no-op.
	if n, err := d.PruneLLMRecords(0, 100); err != nil || n != 0 {
		t.Fatalf("days=0 => (0,nil); got (%d,%v)", n, err)
	}
	if n, err := d.PruneLLMRecords(7, 0); err != nil || n != 0 {
		t.Fatalf("batch=0 => (0,nil); got (%d,%v)", n, err)
	}
	if !exists(aged1) || !exists(recent) {
		t.Fatal("a no-op prune must not delete anything")
	}

	// Batch cap: batchSize=1 removes exactly one of the oldest rows (one of ours).
	if n, err := d.PruneLLMRecords(7, 1); err != nil || n != 1 {
		t.Fatalf("batch=1 should delete exactly 1; got (%d,%v)", n, err)
	}

	// Drain whatever aged rows remain, then assert both ours are gone and the
	// in-window row survives.
	for {
		n, err := d.PruneLLMRecords(7, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	if exists(aged1) || exists(aged2) {
		t.Errorf("aged rows must be pruned: aged1=%v aged2=%v", exists(aged1), exists(aged2))
	}
	if !exists(recent) {
		t.Error("recent row (inside the window) must survive")
	}
}
